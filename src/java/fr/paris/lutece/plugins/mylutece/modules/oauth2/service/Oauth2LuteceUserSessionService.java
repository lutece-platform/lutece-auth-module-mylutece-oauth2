/*
 * Copyright (c) 2002-2021, City of Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.plugins.mylutece.modules.oauth2.service;

import fr.paris.lutece.portal.service.cache.Lutece107Cache;
import fr.paris.lutece.portal.service.cache.LuteceCache;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpSession;

import java.time.Duration;
import java.util.Objects;
import java.util.UUID;

@ApplicationScoped
@Named( "mylutece-oauth2.oauth2LuteceUserSessionService" )
public class Oauth2LuteceUserSessionService implements IOauth2LuteceUserSessionService
{
    // No dot in the name: the core reads the configuration of a cache from core.cache.status.<name>.<property>, cut at the
    // first dot. Declared eternal in mylutece-oauth2.properties: an expired entry would lose the notification of a user
    // who comes back after the expiry (1000 s by default)
    static final String CACHE_NAME = "mylutece-oauth2UserVersionCache";
    private static final String ATTRIBUTE_USER_NAME = "mylutece-oauth2.userName";
    private static final String ATTRIBUTE_USER_VERSION = "mylutece-oauth2.userVersion";
    // time of the last reload that failed, in milliseconds
    static final String ATTRIBUTE_RELOAD_FAILED = "mylutece-oauth2.userReloadFailed";
    // between two tries of a session: a page is not slowed down each time by a provider that fails
    static final long RELOAD_INTERVAL_MS = Duration.ofSeconds( 30 ).toMillis( );

    // Version of each notified user, changed by every notification. The cache is shared by the instances of the site
    // (Hazelcast in a cluster) and the HTTP session too: a notification received by any instance reaches the sessions of
    // the user whatever the instance serving them. A disabled cache would lose the notifications: the cache is required
    // (never disabled, whatever the status saved in the database). A reset only makes every session reload its user once
    @Inject
    @LuteceCache( cacheName = CACHE_NAME, keyType = String.class, valueType = String.class, enable = true, preventGlobalReset = true, required = true )
    private Lutece107Cache<String, String> _cacheUserVersion;

    /**
     * Default constructor for CDI
     */
    public Oauth2LuteceUserSessionService( )
    {
        // Default constructor
    }

    /**
     * {@inheritDoc} The answer stays false until the user is loaded again.
     */
    @Override
    public boolean isLuteceUserUpToDate( HttpSession session )
    {
        String strLuteceUserName = ( session != null ) ? (String) session.getAttribute( ATTRIBUTE_USER_NAME ) : null;

        if ( strLuteceUserName == null )
        {
            return true;
        }

        return Objects.equals( _cacheUserVersion.get( strLuteceUserName ), session.getAttribute( ATTRIBUTE_USER_VERSION ) );
    }

    /**
     * Tells whether the user of a session has to be loaded again now: the user was notified, and the last try did not just fail
     *
     * @param session
     *            the session, or null
     * @return true if the user has to be loaded
     */
    public boolean isReloadDue( HttpSession session )
    {
        if ( isLuteceUserUpToDate( session ) )
        {
            return false;
        }

        Long lFailed = (Long) session.getAttribute( ATTRIBUTE_RELOAD_FAILED );

        return lFailed == null || System.currentTimeMillis( ) - lFailed >= RELOAD_INTERVAL_MS;
    }

    /**
     * Tells that the user of a session could not be loaded again
     *
     * @param session
     *            the session
     */
    public void setReloadFailed( HttpSession session )
    {
        session.setAttribute( ATTRIBUTE_RELOAD_FAILED, System.currentTimeMillis( ) );
    }

    /**
     * Gets the current version of a user
     *
     * @param strLuteceUserName
     *            the name of the user
     * @return the version, or null if the user was never notified
     */
    public String getLuteceUserVersion( String strLuteceUserName )
    {
        return _cacheUserVersion.get( strLuteceUserName );
    }

    @Override
    public void addLuteceUserSession( String strLuteceUserName, HttpSession session )
    {
        addLuteceUserSession( strLuteceUserName, session, _cacheUserVersion.get( strLuteceUserName ) );
    }

    /**
     * Keeps the version of the user held by a session
     *
     * @param strLuteceUserName
     *            the name of the user
     * @param session
     *            the session
     * @param strVersion
     *            the version, read before the user was loaded; null (never notified, or entry evicted) removes the attribute
     */
    public void addLuteceUserSession( String strLuteceUserName, HttpSession session, String strVersion )
    {
        session.setAttribute( ATTRIBUTE_USER_NAME, strLuteceUserName );
        session.setAttribute( ATTRIBUTE_USER_VERSION, strVersion );
    }

    @Override
    public void notifyLuteceUserUpdating( String strLuteceUserName )
    {
        // A new random value rather than a counter: no read-modify-write between the instances
        _cacheUserVersion.put( strLuteceUserName, UUID.randomUUID( ).toString( ) );
    }
}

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

import java.io.IOException;
import java.util.Map;
import java.util.Objects;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.AuthDataClient;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2User;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.service.NoFreeConnectionException;
import fr.paris.lutece.plugins.oauth2.service.RenewalHttpAccessService;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.portal.service.security.LuteceUser;
import fr.paris.lutece.portal.service.security.SecurityRefusalLog;
import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.portal.service.util.RepeatedErrorLog;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * Keeps the signed-in user of a session in step with the provider, page after page: the tokens are renewed, and the user is loaded again after a notification.
 * <p>
 * The simultaneous pages of a session do it one at a time: the first one calls the provider, the others wait, then read the session again and use what the first
 * one got. They only wait for the pages of the same instance, for a limited time: see {@link #getWaitSeconds( )}.
 * </p>
 * <p>
 * A user who can not be loaded again keeps the attributes known by the session, and a later page tries again. There is no limit to how long the known
 * attributes are kept while the provider fails to give the new ones.
 * </p>
 */
@ApplicationScoped
public class Oauth2UserRefreshService
{
    private static final Logger LOGGER = LogManager.getLogger( );
    private static final RepeatedErrorLog REPEATED_ERRORS = new RepeatedErrorLog( LOGGER );
    private static final String KEY_WAIT = "mylutece-oauth2.renewal.wait";
    private static final String KEY_UNREADABLE_USER = "mylutece-oauth2.reload.unreadable";
    private static final String KEY_NO_USER_KEY = "mylutece-oauth2.reload.no_user_key";
    private static final String KNOWN_USER_KEPT = " The attributes already known are kept, another try is made after 30 seconds.";
    private static final String REASON_NO_REFRESH_TOKEN = "no_refresh_token";
    private static final String REASON_REFRESH_FAILED = "refresh_failed";
    private static final String REASON_NO_FREE_CONNECTION = "no_free_connection";
    private static final String REASON_RENEWAL_TIMEOUT = "renewal_timeout";
    private static final String REASON_OTHER_USER = "other_user";

    @Inject
    private TokenService _tokenService;
    @Inject
    @Named( "mylutece-oauth2.authDataClient" )
    private AuthDataClient _authDataClient;
    @Inject
    private Oauth2Service _oauth2Service;
    @Inject
    private Oauth2LuteceUserSessionService _userSessionService;

    /**
     * Renews the tokens of the user of the session and loads the user again if needed. The session is ended if the provider refuses the refresh token.
     *
     * @param request
     *            the request
     * @param bValidateRefreshToken
     *            true to use the refresh token on each page, to know whether the user is still signed in at the provider
     */
    public void refresh( HttpServletRequest request, boolean bValidateRefreshToken )
    {
        HttpSession session = request.getSession( false );

        if ( session == null )
        {
            return;
        }

        try
        {
            refresh( request, session, bValidateRefreshToken );
        }
        catch( IllegalStateException e )
        {
            if ( !isEnded( session ) )
            {
                // another cause: an observer of the sign-in for example
                throw e;
            }

            LOGGER.debug( "OAuth2: the session was ended by another page" );
        }
    }

    private void refresh( HttpServletRequest request, HttpSession session, boolean bValidateRefreshToken )
    {
        LuteceUser user = SecurityService.getInstance( ).getRegisteredUser( request );

        if ( !( user instanceof Oauth2User ) )
        {
            return;
        }

        Token token = ( (Oauth2User) user ).getToken( );

        if ( bValidateRefreshToken && ( token == null || token.getRefreshToken( ) == null ) )
        {
            endSession( request, REASON_NO_REFRESH_TOKEN );
            return;
        }

        if ( token == null || !bValidateRefreshToken && !_userSessionService.isReloadDue( session ) )
        {
            return;
        }

        SessionRenewalLock lock = SessionRenewalLock.join( request, session );
        try
        {
            if ( lock.tryLock( getWaitSeconds( ) ) )
            {
                refreshAlone( request, session, token, bValidateRefreshToken );
            }
            else
            {
                waitIsOver( request, token, bValidateRefreshToken );
            }
        }
        finally
        {
            lock.leave( );
        }
    }

    /**
     * Renews the tokens and loads the user again, while no other page of the session does
     *
     * @param request
     *            the request
     * @param session
     *            the session of the request
     * @param knownToken
     *            the token read before the wait
     * @param bValidateRefreshToken
     *            true to use the refresh token on each page
     */
    private void refreshAlone( HttpServletRequest request, HttpSession session, Token knownToken, boolean bValidateRefreshToken )
    {
        Oauth2User user = readUserAgain( request );

        if ( user == null )
        {
            // signed out by another page during the wait
            return;
        }

        boolean bRenewed = isRenewed( knownToken, user.getToken( ) );

        if ( bValidateRefreshToken && !bRenewed )
        {
            try
            {
                bRenewed = renew( user );
            }
            catch( NoFreeConnectionException e )
            {
                // the provider was not called, nothing is refused: the page is served as after the end of a wait
                endSessionIfExpired( request, user, REASON_NO_FREE_CONNECTION );
                return;
            }

            if ( !bRenewed )
            {
                // the reason is written by TokenService
                endSession( request, REASON_REFRESH_FAILED );
                return;
            }
        }

        if ( _userSessionService.isReloadDue( session ) )
        {
            reload( request, session, user, bRenewed );
        }
    }

    /**
     * Another page of the session is still waiting for the provider. This one is served if the user is known to be signed in: the token was renewed meanwhile,
     * or the access token is still valid.
     *
     * @param request
     *            the request
     * @param knownToken
     *            the token read before the wait
     * @param bValidateRefreshToken
     *            true to use the refresh token on each page
     */
    private void waitIsOver( HttpServletRequest request, Token knownToken, boolean bValidateRefreshToken )
    {
        REPEATED_ERRORS.warnWithoutException( KEY_WAIT, "OAuth2: a page did not wait for the end of another page of its session, that waits for the provider (" + getWaitSeconds( )
                + " s at most). It goes on without the provider if the access token is still valid." );
        Oauth2User user = readUserAgain( request );

        if ( bValidateRefreshToken && user != null && !isRenewed( knownToken, user.getToken( ) ) )
        {
            endSessionIfExpired( request, user, REASON_RENEWAL_TIMEOUT );
        }
    }

    private static void endSessionIfExpired( HttpServletRequest request, Oauth2User user, String strReason )
    {
        if ( user.getToken( ).isExpired( ) )
        {
            endSession( request, strReason );
        }
    }

    /**
     * Gets the longest wait of a page for the other pages of its session. The page that calls the provider may make three calls: the OpenID Connect
     * configuration, the tokens and the user. The wait is three calls with the times of the site, and 2 seconds more: 29 seconds with the default times.
     *
     * @return the wait, in seconds
     */
    static long getWaitSeconds( )
    {
        return 3 * RenewalHttpAccessService.getLongestCall( ).toSeconds( ) + 2;
    }

    private boolean renew( Oauth2User user ) throws NoFreeConnectionException
    {
        Token token = _tokenService.renewToken( user.getToken( ) );

        if ( token == null )
        {
            return false;
        }

        user.setToken( token );
        return true;
    }

    /**
     * Loads the user again after a notification, with a new access token if there is a refresh token, expired or not. Without a valid answer of the provider
     * the known user is kept, and the notification is not forgotten.
     *
     * @param request
     *            the request
     * @param session
     *            the session of the request, never another one: a user who signed out must not get a new session
     * @param user
     *            the user of the session
     * @param bRenewed
     *            true if the access token was just renewed: the refresh token is used once for a page
     */
    private void reload( HttpServletRequest request, HttpSession session, Oauth2User user, boolean bRenewed )
    {
        // read before the call: an update notified during the call is loaded by a later page
        String strVersion = _userSessionService.getLuteceUserVersion( user.getName( ) );
        Oauth2User loadedUser = loadUser( user, bRenewed );
        Oauth2User currentUser = readUserAgain( request );

        // a sign-out by another page between this read and registerUser is not seen: no call is made in between
        if ( currentUser == null || !Objects.equals( currentUser.getName( ), user.getName( ) ) )
        {
            // signed out during the call: the user is not registered again
            return;
        }

        if ( loadedUser == null )
        {
            _userSessionService.setReloadFailed( session );
            return;
        }

        if ( !loadedUser.getName( ).equals( user.getName( ) ) )
        {
            otherUserLoaded( request );
            return;
        }

        // before registerUser, which stores the user, then tells the observers: if one of them fails, the user is up to date and must not be loaded on each page
        _userSessionService.addLuteceUserSession( loadedUser.getName( ), session, strVersion );
        // tells the observers of the sign-in, once: the attributes of the user may be stored
        SecurityService.getInstance( ).registerUser( request, loadedUser );
    }

    private Oauth2User loadUser( Oauth2User user, boolean bRenewed )
    {
        try
        {
            return bRenewed || user.getToken( ).getRefreshToken( ) == null || renew( user ) ? loadUser( user.getToken( ) ) : null;
        }
        catch( NoFreeConnectionException e )
        {
            // already in the log
            return null;
        }
    }

    /**
     * Loads the user from the provider
     *
     * @param token
     *            the token
     * @return the user, or null if the answer does not describe a user
     */
    private Oauth2User loadUser( Token token )
    {
        try
        {
            Map<String, Object> mapUserInfo = _authDataClient.getUserInfoAgain( token );

            if ( mapUserInfo == null )
            {
                // the error is already in the log
                return null;
            }

            Oauth2User user = _oauth2Service.createUser( mapUserInfo, token );
            REPEATED_ERRORS.end( KEY_UNREADABLE_USER );

            if ( user != null && StringUtils.isNotBlank( user.getName( ) ) )
            {
                REPEATED_ERRORS.end( KEY_NO_USER_KEY );
                return user;
            }

            REPEATED_ERRORS.errorWithoutException( KEY_NO_USER_KEY, "OAuth2: a signed-in user is not loaded again, the userinfo has none of the user identifier attributes "
                    + _oauth2Service.getUserKeyDescription( ) + "." + KNOWN_USER_KEPT );
        }
        catch( IOException | RuntimeException e )
        {
            // the message may quote the answer
            REPEATED_ERRORS.errorWithoutMessages( KEY_UNREADABLE_USER, "OAuth2: a signed-in user is not loaded again, the userinfo can not be used." + KNOWN_USER_KEPT, e );
        }

        return null;
    }

    /**
     * The provider describes another user than the one of the session: the session is ended
     *
     * @param request
     *            the request
     */
    private static void otherUserLoaded( HttpServletRequest request )
    {
        endSession( request, REASON_OTHER_USER );
    }

    /**
     * Reads the user in the session and not in the cache of the request: another page may have renewed the tokens or signed the user out
     *
     * @param request
     *            the request
     * @return the user, or null if no OAuth2 user is signed in any more
     */
    private static Oauth2User readUserAgain( HttpServletRequest request )
    {
        LuteceUser user = SecurityService.getInstance( ).getRegisteredUserAgain( request );

        return user instanceof Oauth2User && ( (Oauth2User) user ).getToken( ) != null ? (Oauth2User) user : null;
    }

    private static boolean isEnded( HttpSession session )
    {
        try
        {
            session.getCreationTime( );
            return false;
        }
        catch( IllegalStateException e )
        {
            return true;
        }
    }

    private static boolean isRenewed( Token knownToken, Token token )
    {
        return !Objects.equals( knownToken.getRefreshToken( ), token.getRefreshToken( ) )
                || !Objects.equals( knownToken.getAccessToken( ), token.getAccessToken( ) );
    }

    private static void endSession( HttpServletRequest request, String strReason )
    {
        SecurityRefusalLog.log( SecurityRefusalLog.EVENT_SESSION_ENDED, strReason, SecurityRefusalLog.frontOfficeAccount( request ), request, "oauth2" );
        SecurityService.getInstance( ).logoutUser( request );
    }
}

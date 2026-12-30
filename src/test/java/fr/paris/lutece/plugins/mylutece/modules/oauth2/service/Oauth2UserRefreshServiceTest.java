/*
 * Copyright (c) 2002-2026, City of Paris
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

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2Authentication;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2User;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpSession;
import jakarta.enterprise.inject.Vetoed;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpSession;

/**
 * The pages that wait for another page of their session
 */
public class Oauth2UserRefreshServiceTest extends LuteceTestCase
{
    private static final int VALID = 300;
    private static final int EXPIRED = -1;

    @Inject
    private Oauth2UserRefreshService _refreshService;
    @Inject
    private Oauth2LuteceUserSessionService _userSessionService;
    @Inject
    @Named( "mylutece-oauth2.authentication" )
    private Oauth2Authentication _authentication;

    private ExecutorService _executor;
    private Object _previousAuthentication;

    @BeforeEach
    public void setUpAuthentication( ) throws Exception
    {
        _executor = Executors.newCachedThreadPool( );
        // the authentication of the site is disabled in the unit tests, the logout needs it
        _previousAuthentication = authenticationField( ).get( null );
        authenticationField( ).set( null, _authentication );
    }

    @AfterEach
    public void restoreAuthentication( ) throws Exception
    {
        authenticationField( ).set( null, _previousAuthentication );
        _executor.shutdownNow( );
    }

    /**
     * Each page waits for the page of its session that has the lock, then follows what that page did
     */
    @Test
    public void testPageWaitsThenReadsTheSessionAgain( ) throws Exception
    {
        PageRequest renewed = signIn( "wait-renewed", EXPIRED );
        PageRequest signedOut = signIn( "wait-signed-out", VALID );
        CountDownLatch end = new CountDownLatch( 1 );
        try
        {
            holdLock( renewed, end );
            holdLock( signedOut, end );
            Future<?> renewedPage = refresh( renewed, true );
            Future<?> signedOutPage = refresh( signedOut, true );
            assertThrows( TimeoutException.class, ( ) -> renewedPage.get( 2, TimeUnit.SECONDS ) );
            assertFalse( signedOutPage.isDone( ) );

            // no other token is asked for: the provider of the tests does not exist, the session would be ended
            user( renewed ).setToken( token( "new", EXPIRED ) );
            signedOut.getSession( ).removeAttribute( "lutece_user" );
            end.countDown( );
            renewedPage.get( 5, TimeUnit.SECONDS );
            signedOutPage.get( 5, TimeUnit.SECONDS );
        }
        finally
        {
            end.countDown( );
        }

        assertNotNull( user( renewed ) );
        assertEquals( "test-access-new", user( renewed ).getToken( ).getAccessToken( ) );
        assertNull( user( signedOut ), "the user signed out meanwhile is not served as signed in" );
    }

    /**
     * Two sessions do not wait for each other, and no lock is kept after the last page
     */
    @Test
    public void testLockOfASession( ) throws Exception
    {
        PageRequest request = signIn( "lock-first", VALID );
        PageRequest other = signIn( "lock-other", VALID );
        int nBefore = SessionRenewalLock.count( );
        CountDownLatch end = new CountDownLatch( 1 );
        Future<?> holder = holdLock( request, end );

        SessionRenewalLock free = SessionRenewalLock.join( other, other.getSession( ) );
        assertTimeoutPreemptively( Duration.ofSeconds( 5 ), ( ) -> {
            SessionRenewalLock same = SessionRenewalLock.join( other, other.getSession( ) );
            same.lock( );
            same.leave( );
        } );
        assertEquals( nBefore + 2, SessionRenewalLock.count( ) );
        free.leave( );
        assertEquals( nBefore + 1, SessionRenewalLock.count( ) );

        end.countDown( );
        holder.get( 5, TimeUnit.SECONDS );
        assertEquals( nBefore, SessionRenewalLock.count( ) );
    }

    private Future<?> refresh( PageRequest request, boolean bValidateRefreshToken )
    {
        return _executor.submit( ( ) -> _refreshService.refresh( request, bValidateRefreshToken ) );
    }

    private Future<?> holdLock( PageRequest request, CountDownLatch end ) throws InterruptedException
    {
        CountDownLatch held = new CountDownLatch( 1 );
        Future<?> holder = _executor.submit( ( ) -> {
            SessionRenewalLock lock = SessionRenewalLock.join( request, request.getSession( ) );
            try
            {
                lock.lock( );
                held.countDown( );
                return end.await( 60, TimeUnit.SECONDS );
            }
            finally
            {
                lock.leave( );
            }
        } );
        assertTrue( held.await( 5, TimeUnit.SECONDS ) );
        return holder;
    }

    private PageRequest signIn( String strName, int nExpiresIn )
    {
        PageRequest request = new PageRequest( strName );
        request.getSession( true ).setAttribute( "lutece_user", new Oauth2User( strName, token( "first", nExpiresIn ), _authentication ) );
        _userSessionService.addLuteceUserSession( strName, request.getSession( true ) );
        return request;
    }

    private static Oauth2User user( PageRequest request )
    {
        return (Oauth2User) SecurityService.getInstance( ).getRegisteredUser( request );
    }

    private static Token token( String strValue, int nExpiresIn )
    {
        Token token = new Token( );
        token.setAccessToken( "test-access-" + strValue );
        token.setRefreshToken( "test-refresh-" + strValue );
        token.setExpiresIn( nExpiresIn );
        return token;
    }

    private static Field authenticationField( ) throws NoSuchFieldException
    {
        Field field = SecurityService.class.getDeclaredField( "_authenticationService" );
        field.setAccessible( true );
        return field;
    }

    /**
     * Session that can be ended
     */
    @Vetoed
    private static class EndedSession extends MockHttpSession
    {
        private volatile boolean _bInvalidated;

        @Override
        public void invalidate( )
        {
            _bInvalidated = true;
        }
    }

    /**
     * Request with the session id sent by the browser
     */
    @Vetoed
    private static class PageRequest extends MockHttpServletRequest
    {
        private final String _strId;
        private final EndedSession _session = new EndedSession( );

        PageRequest( String strId )
        {
            _strId = strId;
        }

        @Override
        public HttpSession getSession( boolean bCreate )
        {
            return _session._bInvalidated ? null : _session;
        }

        @Override
        public HttpSession getSession( )
        {
            return getSession( true );
        }

        @Override
        public String getRequestedSessionId( )
        {
            return _strId;
        }
    }
}

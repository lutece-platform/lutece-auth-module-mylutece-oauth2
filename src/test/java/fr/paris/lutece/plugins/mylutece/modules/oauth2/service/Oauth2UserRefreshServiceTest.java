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
     * The wait is over, the provider still does not answer: only a user whose access token is still valid is served as signed in
     */
    @Test
    public void testEndOfTheWait( ) throws Exception
    {
        PageRequest valid = signIn( "wait-valid", VALID );
        PageRequest expired = signIn( "wait-expired", EXPIRED );
        PageRequest renewed = signIn( "wait-renewed", EXPIRED );
        PageRequest signedOut = signIn( "wait-signed-out", EXPIRED );
        PageRequest onlyReload = signIn( "wait-reload", EXPIRED );
        _userSessionService.notifyLuteceUserUpdating( "wait-reload" );
        CountDownLatch end = new CountDownLatch( 1 );
        try
        {
            for ( PageRequest request : new PageRequest [ ] { valid, expired, renewed, signedOut, onlyReload } )
            {
                holdLock( request, end );
            }

            long lStart = System.nanoTime( );
            Future<?> [ ] pages = { refresh( valid, true ), refresh( expired, true ), refresh( renewed, true ), refresh( signedOut, true ),
                    refresh( onlyReload, false ) };
            Thread.sleep( 2000 );
            // the page that has the lock ends its work just before the end of the wait of the others
            user( renewed ).setToken( token( "new", EXPIRED ) );
            signedOut.getSession( ).removeAttribute( "lutece_user" );
            for ( Future<?> page : pages )
            {
                page.get( 40, TimeUnit.SECONDS );
            }
            long lSeconds = TimeUnit.NANOSECONDS.toSeconds( System.nanoTime( ) - lStart );
            assertEquals( 29, Oauth2UserRefreshService.getWaitSeconds( ) );
            assertTrue( lSeconds >= 28 && lSeconds < 34, lSeconds + " s" );
        }
        finally
        {
            end.countDown( );
        }

        assertNotNull( user( valid ) );
        assertNull( user( expired ) );
        assertNotNull( user( renewed ) );
        assertNull( user( signedOut ) );
        assertNotNull( user( onlyReload ), "without the check of the refresh token, a page never ends the session" );
    }

    /**
     * The pages before this one take 27 seconds, three calls of 1 + 3 + 5 seconds each, and the provider does not send expires_in: this page waits, then uses their
     * token
     */
    @Test
    public void testWaitIsLongerThanThreeSlowCalls( ) throws Exception
    {
        PageRequest request = signIn( "wait-slow", 0 );
        CountDownLatch end = new CountDownLatch( 1 );
        holdLock( request, end );
        try
        {
            Future<?> page = refresh( request, true );
            Thread.sleep( 27000 );
            assertNotNull( user( request ), "the session is ended while another page was about to succeed" );
            user( request ).setToken( token( "new", 0 ) );
            end.countDown( );
            page.get( 5, TimeUnit.SECONDS );
        }
        finally
        {
            end.countDown( );
        }

        assertNotNull( user( request ) );
    }

    /**
     * An interrupted page does not have the lock, and the interruption is not lost
     */
    @Test
    public void testInterruptedWait( ) throws Exception
    {
        PageRequest request = signIn( "wait-interrupted", VALID );
        CountDownLatch end = new CountDownLatch( 1 );
        holdLock( request, end );
        try
        {
            Future<Boolean> page = _executor.submit( ( ) -> {
                Thread.currentThread( ).interrupt( );
                _refreshService.refresh( request, true );
                return Thread.interrupted( );
            } );

            assertTrue( page.get( 5, TimeUnit.SECONDS ) );
            assertNotNull( user( request ) );
        }
        finally
        {
            end.countDown( );
        }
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
            same.tryLock( 1 );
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
                lock.tryLock( 1 );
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

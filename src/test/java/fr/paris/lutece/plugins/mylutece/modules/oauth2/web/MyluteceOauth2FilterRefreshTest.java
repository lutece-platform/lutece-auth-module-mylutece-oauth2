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
package fr.paris.lutece.plugins.mylutece.modules.oauth2.web;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.LoggerConfig;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.AuthDataClient;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2Authentication;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2User;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.MyluteceOauth2Plugin;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2LuteceUserSessionService;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2UserRefreshService;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.IDToken;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.portal.business.event.LuteceUserEvent;
import fr.paris.lutece.portal.service.plugin.PluginService;
import fr.paris.lutece.portal.service.security.LuteceUser;
import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.portal.service.util.RepeatedErrorLog;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpServletResponse;
import fr.paris.lutece.test.mocks.MockHttpSession;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Vetoed;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpSession;

/**
 * The tokens of a signed-in user, renewed on every page: a provider played by a local HTTP server
 */
public class MyluteceOauth2FilterRefreshTest extends LuteceTestCase
{
    private static final String ATTRIBUTE_LUTECE_USER = "lutece_user";
    private static final String USER = "test-user";
    private static final String GIVEN_NAME = "user.name.given";
    private static final String ATTRIBUTE_RELOAD_FAILED = "mylutece-oauth2.userReloadFailed";
    private static final String PROPERTY_IDENTITY_KEY = "mylutece-oauth2.attributeIdentityKey";
    private static final long SECOND_CALL_WAIT_MS = 3000;

    @Inject
    private MyluteceOauth2Filter _filter;
    @Inject
    private Oauth2LuteceUserSessionService _userSessionService;
    @Inject
    private Oauth2UserRefreshService _refreshService;
    @Inject
    @Named( "mylutece-oauth2.authentication" )
    private Oauth2Authentication _authentication;
    @Inject
    @Named( "mylutece-oauth2.authDataClient" )
    private AuthDataClient _dataClient;
    @Inject
    @Named( "oauth2.server" )
    private AuthServerConf _serverConf;

    private Provider _provider;
    private String _strPreviousTokenUri;
    private String _strPreviousDataUri;
    private Object _previousAuthentication;

    @BeforeEach
    public void startProvider( ) throws Exception
    {
        PluginService.getPlugin( MyluteceOauth2Plugin.PLUGIN_NAME ).install( );
        _provider = new Provider( );
        _strPreviousTokenUri = _serverConf.getTokenEndpointUri( );
        _strPreviousDataUri = _dataClient.getDataServerUri( );
        _serverConf.setTokenEndpointUri( _provider.url( "/token" ) );
        _dataClient.setDataServerUri( _provider.url( "/userinfo" ) );
        // the authentication of the site is disabled in the unit tests, the logout needs it
        _previousAuthentication = authenticationField( ).get( null );
        authenticationField( ).set( null, _authentication );
    }

    @AfterEach
    public void stopProvider( ) throws Exception
    {
        authenticationField( ).set( null, _previousAuthentication );
        _serverConf.setTokenEndpointUri( _strPreviousTokenUri );
        _dataClient.setDataServerUri( _strPreviousDataUri );
        _provider.stop( );
    }

    /**
     * Control: a provider that changes the refresh token each time, one page after the other
     */
    @Test
    public void testUserStaysSignedInPageAfterPage( ) throws Exception
    {
        LocalSession session = signIn( );

        get( session );
        get( session );
        get( session );

        assertFalse( session._bInvalidated );
        assertEquals( 3, _provider._nRefresh.get( ) );
        assertEquals( 0, _provider._nRefused.get( ) );
    }

    /**
     * RFC 6749, section 6: the provider may give no new refresh token, the user stays signed in with the one in use
     */
    @Test
    public void testUserStaysSignedInWithoutNewRefreshToken( ) throws Exception
    {
        _provider._bRotation = false;
        LocalSession session = signIn( );

        get( session );
        assertFalse( session._bInvalidated, "first page" );
        get( session );

        assertFalse( session._bInvalidated, "the session is ended on the second page: the refresh token in use was lost" );
        assertEquals( 2, _provider._nRefresh.get( ) );
    }

    /**
     * The userinfo endpoint fails when the user is loaded again: the page is served with the user known by the session
     */
    @Test
    public void testReloadWithoutUserInfoServesThePage( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._bUserInfoFails = true;

        AtomicInteger nServed = new AtomicInteger( );
        assertDoesNotThrow( ( ) -> _filter.doFilter( new SessionRequest( session ), new MockHttpServletResponse( ), ( req, resp ) -> nServed.incrementAndGet( ) ) );

        assertEquals( 1, nServed.get( ) );
        assertFalse( session._bInvalidated );
        assertNotNull( session.getAttribute( ATTRIBUTE_LUTECE_USER ) );
    }

    /**
     * An update of the user that could not be loaded is loaded by a later page, it is not forgotten
     */
    @Test
    public void testFailedReloadIsTriedAgain( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._strGivenName = "After";
        _provider._bUserInfoFails = true;
        get( session );
        _provider._bUserInfoFails = false;
        int nCalls = _provider._nUserInfo.get( );

        get( session );

        assertEquals( nCalls, _provider._nUserInfo.get( ), "the provider that just failed is not called on each page" );
        assertEquals( "Before", givenName( session ) );

        session.setAttribute( ATTRIBUTE_RELOAD_FAILED, System.currentTimeMillis( ) - 31000 );
        get( session );

        assertFalse( session._bInvalidated );
        assertEquals( "After", givenName( session ), "the update of the user is lost" );
    }

    /**
     * The userinfo answer has no user identifier: the user known by the session is kept
     */
    @Test
    public void testReloadWithoutIdentifierKeepsTheUser( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._strUserInfo = "{\"prenom\":\"After\"}";

        get( session );

        assertFalse( session._bInvalidated );
        assertNotNull( session.getAttribute( ATTRIBUTE_LUTECE_USER ), "the user is signed out" );
        assertEquals( "Before", givenName( session ) );
    }

    /**
     * Site where the user is named after the subject of the id_token, that the provider does not give again: the user stays the same
     */
    @Test
    public void testReloadKeepsTheUserNamedAfterTheSubject( ) throws Exception
    {
        System.setProperty( PROPERTY_IDENTITY_KEY, "sub" );
        try
        {
            IDToken idToken = new IDToken( );
            idToken.setSubject( "test-subject" );
            LocalSession session = new LocalSession( );
            signIn( session, "test-subject" );
            ( (Oauth2User) session.getAttribute( ATTRIBUTE_LUTECE_USER ) ).getToken( ).setIdToken( idToken );
            _userSessionService.notifyLuteceUserUpdating( "test-subject" );
            _provider._strGivenName = "After";

            get( session );

            assertFalse( session._bInvalidated );
            assertEquals( "test-subject", ( (LuteceUser) session.getAttribute( ATTRIBUTE_LUTECE_USER ) ).getName( ) );
            assertEquals( "After", givenName( session ) );
        }
        finally
        {
            System.clearProperty( PROPERTY_IDENTITY_KEY );
        }
    }

    /**
     * The provider describes another user: the session is ended, and the log line does not name them
     */
    @Test
    public void testOtherUserEndsTheSession( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._strUserInfo = "{\"uid\":\"another-person\",\"prenom\":\"After\"}";
        LogLines log = new LogLines( );
        LoggerConfig security = LoggerContext.getContext( false ).getConfiguration( ).getLoggerConfig( "lutece.security" );
        log.start( );
        security.addAppender( log, Level.ALL, null );
        SessionRequest request = new SessionRequest( session );
        AtomicReference<LuteceUser> served = new AtomicReference<>( );
        try
        {
            _filter.doFilter( request, new MockHttpServletResponse( ), ( req, resp ) -> served.set( SecurityService.getInstance( ).getRegisteredUser( request ) ) );
        }
        finally
        {
            security.removeAppender( log.getName( ) );
            log.stop( );
        }

        assertTrue( session._bInvalidated );
        assertNull( served.get( ) );
        List<String> listLines = log._listMessages.stream( ).filter( m -> m.contains( "other_user" ) ).toList( );
        assertEquals( 1, listLines.size( ), log._listMessages.toString( ) );
        assertFalse( listLines.get( 0 ).contains( "another-person" ) || listLines.get( 0 ).contains( "test-access" ) || listLines.get( 0 ).contains( "test-refresh" ) );
    }

    /**
     * Another page ends the session at any time: the page is served without user and without error, and no other session is created
     */
    @Test
    public void testSessionEndedByAnotherPage( ) throws Exception
    {
        // isReloadDue
        assertServedWithoutUser( "get mylutece-oauth2.userName", true );
        assertServedWithoutUser( "get mylutece-oauth2.userName", false );
        // addLuteceUserSession
        assertServedWithoutUser( "set mylutece-oauth2.userName", true );
        // setReloadFailed
        _provider._bUserInfoFails = true;
        assertServedWithoutUser( "set " + ATTRIBUTE_RELOAD_FAILED, true );
        // endSession
        _provider._nRefuseFrom = 1;
        assertServedWithoutUser( "invalidate", true );
    }

    private void assertServedWithoutUser( String strEndedBefore, boolean bValidateRefreshToken )
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        SignInObserver.COUNT.set( 0 );
        session._strEndedBefore = strEndedBefore;
        SessionRequest request = new SessionRequest( session );

        assertDoesNotThrow( ( ) -> _refreshService.refresh( request, bValidateRefreshToken ), strEndedBefore );

        assertTrue( session._bInvalidated, strEndedBefore );
        assertFalse( session._bAskedAgain, "a session is asked for again: " + strEndedBefore );
        assertEquals( 0, SignInObserver.COUNT.get( ), "the user is registered again: " + strEndedBefore );
        assertNull( SecurityService.getInstance( ).getRegisteredUser( request ), strEndedBefore );
    }

    /**
     * An observer of the sign-in fails: the failure is not hidden, and the user, already up to date, is not loaded again by the next page
     */
    @Test
    public void testFailureOfAnObserverIsNotHidden( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._strGivenName = "After";
        SignInObserver._bFails = true;
        try
        {
            IllegalStateException e = assertThrows( IllegalStateException.class, ( ) -> get( session ) );
            assertEquals( "observer", e.getMessage( ) );
            assertEquals( "After", givenName( session ) );

            assertDoesNotThrow( ( ) -> get( session ) );
            assertEquals( 1, _provider._nUserInfo.get( ) );
        }
        finally
        {
            SignInObserver._bFails = false;
        }
    }

    /**
     * An answer that can not be used is written once in the log, without what it holds
     */
    @Test
    public void testUnusableUserInfoIsWrittenOnce( ) throws Exception
    {
        LocalSession session = signIn( );
        // a user loaded: the errors of the other tests are over
        _userSessionService.notifyLuteceUserUpdating( USER );
        get( session );

        List<String> listUnreadable = errorsOfTwoReloads( session, "private-answer" );
        List<String> listNoKey = errorsOfTwoReloads( session, "{\"prenom\":\"private-answer\"}" );

        assertEquals( 1, listUnreadable.size( ), listUnreadable.toString( ) );
        assertTrue( listUnreadable.get( 0 ).contains( "can not be used" ), listUnreadable.toString( ) );
        assertEquals( 1, listNoKey.size( ), listNoKey.toString( ) );
        assertTrue( listNoKey.get( 0 ).contains( "mylutece-oauth2.attributeKeyUsername" ), listNoKey.toString( ) );
        assertFalse( ( listUnreadable.toString( ) + listNoKey ).contains( "private-answer" ) );
        assertFalse( ( listUnreadable.toString( ) + listNoKey ).contains( USER ) );
    }

    private List<String> errorsOfTwoReloads( LocalSession session, String strUserInfo ) throws Exception
    {
        _provider._strUserInfo = strUserInfo;
        _userSessionService.notifyLuteceUserUpdating( USER );
        LogLines log = new LogLines( );
        LoggerConfig logger = LoggerContext.getContext( false ).getConfiguration( ).getLoggerConfig( Oauth2UserRefreshService.class.getName( ) );
        log.start( );
        logger.addAppender( log, Level.ALL, null );
        try
        {
            for ( int i = 0; i < 2; i++ )
            {
                session.removeAttribute( ATTRIBUTE_RELOAD_FAILED );
                get( session );
                assertNotNull( session.getAttribute( ATTRIBUTE_RELOAD_FAILED ) );
            }
        }
        finally
        {
            logger.removeAppender( log.getName( ) );
            log.stop( );
        }
        return log._listMessages.stream( ).filter( m -> m.startsWith( "ERROR" ) ).toList( );
    }

    /**
     * The user signs out while the provider is called: the user is not registered again
     */
    @Test
    public void testSignOutDuringTheReload( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._duringUserInfo = ( ) -> session.removeAttribute( ATTRIBUTE_LUTECE_USER );

        get( session );

        assertNull( session.getAttribute( ATTRIBUTE_LUTECE_USER ), "the user who signed out is signed in again" );
    }

    /**
     * An update notified while the user is loaded is loaded by the next page
     */
    @Test
    public void testUpdateDuringTheReloadIsKept( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._duringUserInfo = ( ) -> _userSessionService.notifyLuteceUserUpdating( USER );
        get( session );
        _provider._duringUserInfo = null;
        _provider._strGivenName = "After";

        get( session );

        assertEquals( "After", givenName( session ) );
    }

    /**
     * The observers of the sign-in are told once that the user is loaded again
     */
    @Test
    public void testReloadIsToldOnce( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        SignInObserver.COUNT.set( 0 );

        get( session );
        assertEquals( 1, SignInObserver.COUNT.get( ) );

        get( session );
        assertEquals( 1, SignInObserver.COUNT.get( ), "no reload, nothing to tell" );
    }

    /**
     * A page that loads the user again uses the refresh token once
     */
    @Test
    public void testReloadUsesTheRefreshTokenOnce( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        _provider._strGivenName = "After";

        get( session );

        assertEquals( "After", givenName( session ) );
        assertEquals( 1, _provider._nRefresh.get( ), "calls of the token endpoint for one page" );
    }

    /**
     * Two simultaneous pages of one session, with a provider that changes the refresh token each time: the user stays signed in
     */
    @Test
    public void testSimultaneousPagesKeepTheSession( ) throws Exception
    {
        LocalSession session = signIn( );
        // the first call waits for a second one, for a limited time: with one call only, the answer is given after the wait
        _provider._simultaneous = new CountDownLatch( 2 );
        ExecutorService executor = Executors.newFixedThreadPool( 2 );
        try
        {
            Future<?> first = executor.submit( ( ) -> { get( session ); return null; } );
            Future<?> second = executor.submit( ( ) -> { get( session ); return null; } );
            first.get( 30, TimeUnit.SECONDS );
            second.get( 30, TimeUnit.SECONDS );
        }
        finally
        {
            executor.shutdownNow( );
        }

        assertEquals( 0, _provider._nRefused.get( ), "refresh tokens refused by the provider: the same one was sent twice" );
        assertFalse( session._bInvalidated, "the session is ended by the refusal of the second page" );
        assertEquals( 1, _provider._nRefresh.get( ), "the second page uses the token of the first one" );
    }

    /**
     * The provider gives new tokens, then never sends the user: the page does not wait without limit, and keeps the known user
     */
    @Test
    public void testSilentUserInfo( ) throws Exception
    {
        LocalSession session = signIn( );
        _userSessionService.notifyLuteceUserUpdating( USER );
        CountDownLatch end = new CountDownLatch( 1 );
        _provider._duringUserInfo = ( ) -> {
            try
            {
                end.await( 30, TimeUnit.SECONDS );
            }
            catch( InterruptedException e )
            {
                Thread.currentThread( ).interrupt( );
            }
        };
        long lStart = System.nanoTime( );

        get( session );

        long lPage = TimeUnit.NANOSECONDS.toMillis( System.nanoTime( ) - lStart );
        end.countDown( );
        assertTrue( lPage < 9000, "page: " + lPage + " ms" );
        assertEquals( "Before", givenName( session ) );
    }

    /**
     * All the connections of the instance are used by calls without answer: a page that can not call the provider is served if its access token is valid. The
     * sessions whose refresh token was sent, without an answer in time, are ended.
     */
    @Test
    public void testNoFreeConnection( ) throws Exception
    {
        int nConnections = 50;
        _provider._simultaneous = new CountDownLatch( nConnections + 10 );
        _provider._nWaitMs = 30000;
        ExecutorService executor = Executors.newFixedThreadPool( nConnections );
        try
        {
            List<LocalSession> listCalling = new ArrayList<>( );
            List<Future<?>> listPages = new ArrayList<>( );
            for ( int i = 0; i < nConnections; i++ )
            {
                LocalSession session = signIn( );
                listCalling.add( session );
                listPages.add( executor.submit( ( ) -> {
                    get( session );
                    return null;
                } ) );
            }
            LocalSession valid = signIn( );
            LocalSession expired = signIn( );
            ( (Oauth2User) expired.getAttribute( ATTRIBUTE_LUTECE_USER ) ).getToken( ).setExpiresIn( -1 );
            for ( int i = 0; i < 100 && _provider._nRefresh.get( ) < nConnections; i++ )
            {
                Thread.sleep( 20 );
            }
            assertEquals( nConnections, _provider._nRefresh.get( ) );

            get( valid );
            get( expired );

            assertFalse( valid._bInvalidated, "the provider was not called, the access token is valid" );
            assertTrue( expired._bInvalidated, "the access token is expired" );
            assertEquals( nConnections, _provider._nRefresh.get( ) );
            for ( Future<?> page : listPages )
            {
                page.get( 20, TimeUnit.SECONDS );
            }
            assertTrue( listCalling.stream( ).allMatch( s -> s._bInvalidated ), "no answer in time" );
        }
        finally
        {
            executor.shutdownNow( );
        }
    }

    /**
     * Some sessions wait too long while others are renewed: the warning is still counted as one condition
     */
    @Test
    public void testRenewalDoesNotEndTheWarningOfTheWaits( ) throws Exception
    {
        Field field = Oauth2UserRefreshService.class.getDeclaredField( "REPEATED_ERRORS" );
        field.setAccessible( true );
        RepeatedErrorLog errors = (RepeatedErrorLog) field.get( null );
        errors.warnWithoutException( "mylutece-oauth2.renewal.wait", "test" );

        get( signIn( ) );

        assertEquals( 1, _provider._nRefresh.get( ) );
        assertTrue( errors.end( "mylutece-oauth2.renewal.wait" ) >= 1 );
    }

    /**
     * More sessions than connections to the provider, which never answers: the longest page
     */
    @Test
    public void testSilentProviderDoesNotBlockTheOtherSessions( ) throws Exception
    {
        int nSessions = 60;
        _provider._simultaneous = new CountDownLatch( nSessions + 1 );
        _provider._nWaitMs = 30000;
        ExecutorService executor = Executors.newFixedThreadPool( nSessions );
        try
        {
            List<Callable<Long>> listPages = new ArrayList<>( );
            for ( int i = 0; i < nSessions; i++ )
            {
                LocalSession session = signIn( );
                listPages.add( ( ) -> {
                    long lStart = System.nanoTime( );
                    get( session );
                    return TimeUnit.NANOSECONDS.toMillis( System.nanoTime( ) - lStart );
                } );
            }
            long lLongest = 0;
            for ( Future<Long> page : executor.invokeAll( listPages ) )
            {
                lLongest = Math.max( lLongest, page.get( ) );
            }

            assertTrue( lLongest < 9000, "longest page: " + lLongest + " ms" );
        }
        finally
        {
            executor.shutdownNow( );
        }
    }

    /**
     * Two simultaneous pages, and the provider refuses the refresh token: none of them is served to the user as signed in
     */
    @Test
    public void testSimultaneousPagesAfterARefusal( ) throws Exception
    {
        LocalSession session = signIn( );
        _provider._nRefuseFrom = 1;
        _provider._simultaneous = new CountDownLatch( 2 );
        AtomicInteger nSignedIn = new AtomicInteger( );
        AtomicInteger nServed = new AtomicInteger( );
        ExecutorService executor = Executors.newFixedThreadPool( 2 );
        try
        {
            Callable<Void> page = ( ) -> {
                SessionRequest request = new SessionRequest( session );
                _filter.doFilter( request, new MockHttpServletResponse( ), ( req, resp ) -> {
                    nServed.incrementAndGet( );
                    if ( SecurityService.getInstance( ).getRegisteredUser( request ) != null )
                    {
                        nSignedIn.incrementAndGet( );
                    }
                } );
                return null;
            };
            for ( Future<Void> future : executor.invokeAll( List.of( page, page ), 30, TimeUnit.SECONDS ) )
            {
                future.get( );
            }
        }
        finally
        {
            executor.shutdownNow( );
        }

        assertEquals( 2, nServed.get( ) );
        assertEquals( 0, nSignedIn.get( ) );
        assertEquals( 1, _provider._nRefresh.get( ), "the refused refresh token is not sent again" );
    }

    /**
     * Session shared by the instances, writeContents=GET_AND_SET_ATTRIBUTES (the configuration of the Lutece sites with several instances): the next page is
     * served by another instance and finds the new token
     */
    @Test
    public void testNewTokenIsSharedWhenReadAttributesAreWritten( ) throws Exception
    {
                Map<String, byte [ ]> store = new HashMap<>( );
        StoredSession instance0 = new StoredSession( store );
        signIn( instance0 );
        instance0.endRequest( );

        StoredSession instance1 = new StoredSession( store );
        get( instance1 );
        instance1.endRequest( );
        assertFalse( instance1._bInvalidated, "first page" );

        StoredSession instance2 = new StoredSession( store );
        get( instance2 );

        assertEquals( 0, _provider._nRefused.get( ), "the other instance sent the previous refresh token: the new one was not written in the shared session" );
        assertFalse( instance2._bInvalidated );
    }

    private LocalSession signIn( )
    {
        LocalSession session = new LocalSession( );
        signIn( session );
        return session;
    }

    private void signIn( LocalSession session )
    {
        signIn( session, USER );
    }

    private static String givenName( LocalSession session )
    {
        return ( (LuteceUser) session.getAttribute( ATTRIBUTE_LUTECE_USER ) ).getUserInfo( GIVEN_NAME );
    }

    private void signIn( LocalSession session, String strName )
    {
        Oauth2User user = new Oauth2User( strName, _provider.newToken( ), _authentication );
        user.setUserInfo( GIVEN_NAME, "Before" );
        session.setAttribute( ATTRIBUTE_LUTECE_USER, user );
        _userSessionService.addLuteceUserSession( strName, session );
    }

    private void get( LocalSession session ) throws Exception
    {
        _filter.doFilter( new SessionRequest( session ), new MockHttpServletResponse( ), ( req, resp ) -> {
        } );
    }

    private static Field authenticationField( ) throws NoSuchFieldException
    {
        Field field = SecurityService.class.getDeclaredField( "_authenticationService" );
        field.setAccessible( true );
        return field;
    }

    /**
     * Counts the sign-ins told to the application
     */
    @ApplicationScoped
    public static class SignInObserver
    {
        static final AtomicInteger COUNT = new AtomicInteger( );
        static volatile boolean _bFails;

        void onEvent( @Observes LuteceUserEvent event )
        {
            if ( event.getType( ) == LuteceUserEvent.EventType.LOGIN_SUCCESSFUL )
            {
                COUNT.incrementAndGet( );
                if ( _bFails )
                {
                    throw new IllegalStateException( "observer" );
                }
            }
        }
    }

    /**
     * Keeps the lines of a log
     */
    @Vetoed
    private static class LogLines extends AbstractAppender
    {
        private final List<String> _listMessages = new CopyOnWriteArrayList<>( );

        LogLines( )
        {
            super( "MyluteceOauth2FilterRefreshTest", null, null, true, Property.EMPTY_ARRAY );
        }

        @Override
        public void append( LogEvent event )
        {
            _listMessages.add( event.getLevel( ) + " " + event.getMessage( ).getFormattedMessage( ) + ( event.getThrown( ) != null ? " " + event.getThrown( ) : "" ) );
        }
    }

    /**
     * Session of one instance, that can be ended
     */
    @Vetoed
    private static class LocalSession extends MockHttpSession
    {
        volatile boolean _bInvalidated;
        volatile boolean _bAskedAgain;
        // the call before which another page ends the session: get, set or invalidate, and the name of the attribute
        volatile String _strEndedBefore;

        private void call( String strCall )
        {
            if ( strCall.equals( _strEndedBefore ) )
            {
                _bInvalidated = true;
            }
            if ( _bInvalidated )
            {
                throw new IllegalStateException( "The session is ended" );
            }
        }

        @Override
        public long getCreationTime( )
        {
            call( "getCreationTime" );
            return super.getCreationTime( );
        }

        @Override
        public synchronized Object getAttribute( String strName )
        {
            call( "get " + strName );
            return super.getAttribute( strName );
        }

        @Override
        public synchronized void setAttribute( String strName, Object value )
        {
            call( "set " + strName );
            super.setAttribute( strName, value );
        }

        @Override
        public synchronized void removeAttribute( String strName )
        {
            super.removeAttribute( strName );
        }

        @Override
        public void invalidate( )
        {
            call( "invalidate" );
            _bInvalidated = true;
        }
    }

    /**
     * Copy of a shared session in an instance: read from the store at the first access, written at the end of the request
     */
    @Vetoed
    private static class StoredSession extends LocalSession
    {
        private final Map<String, byte [ ]> _store;
        private final Set<String> _setToWrite = new HashSet<>( );

        StoredSession( Map<String, byte [ ]> store )
        {
            _store = store;
        }

        @Override
        public synchronized Object getAttribute( String strName )
        {
            Object value = super.getAttribute( strName );
            if ( value == null && _store.containsKey( strName ) )
            {
                value = deserialize( _store.get( strName ) );
                super.setAttribute( strName, value );
            }
            if ( value != null )
            {
                _setToWrite.add( strName );
            }
            return value;
        }

        @Override
        public synchronized void setAttribute( String strName, Object value )
        {
            super.setAttribute( strName, value );
            _setToWrite.add( strName );
        }

        void endRequest( )
        {
            for ( String strName : _setToWrite )
            {
                Object value = super.getAttribute( strName );
                if ( value != null )
                {
                    _store.put( strName, serialize( value ) );
                }
            }
        }

        private static byte [ ] serialize( Object value )
        {
            try
            {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream( );
                try ( ObjectOutputStream out = new ObjectOutputStream( bytes ) )
                {
                    out.writeObject( value );
                }
                return bytes.toByteArray( );
            }
            catch( IOException e )
            {
                throw new UncheckedIOException( e );
            }
        }

        private static Object deserialize( byte [ ] bytes )
        {
            try ( ObjectInputStream in = new ObjectInputStream( new ByteArrayInputStream( bytes ) ) )
            {
                return in.readObject( );
            }
            catch( IOException | ClassNotFoundException e )
            {
                throw new IllegalStateException( e );
            }
        }
    }

    /**
     * GET request of a given session
     */
    @Vetoed
    private static class SessionRequest extends MockHttpServletRequest
    {
        private final LocalSession _session;
        private final String _strRequestedId;

        SessionRequest( LocalSession session )
        {
            _session = session;
            _strRequestedId = session.getId( );
            setMethod( "GET" );
        }

        @Override
        public HttpSession getSession( boolean bCreate )
        {
            _session._bAskedAgain |= _session._bInvalidated && bCreate;
            return _session._bInvalidated ? null : _session;
        }

        @Override
        public HttpSession getSession( )
        {
            return getSession( true );
        }

        @Override
        public String changeSessionId( )
        {
            return _session.changeSessionId( );
        }

        @Override
        public String getRequestedSessionId( )
        {
            return _strRequestedId;
        }
    }

    /**
     * OAuth2 provider: only the last refresh token given is accepted
     */
    @Vetoed
    private static class Provider
    {
        private final HttpServer _server;
        private final ExecutorService _executor = Executors.newCachedThreadPool( );
        private final AtomicInteger _nNumber = new AtomicInteger( );
        private final AtomicInteger _nRefresh = new AtomicInteger( );
        private final AtomicInteger _nRefused = new AtomicInteger( );
        private final List<String> _listValid = new CopyOnWriteArrayList<>( );
        private volatile boolean _bRotation = true;
        private volatile boolean _bUserInfoFails;
        private volatile String _strUserInfo;
        private volatile Runnable _duringUserInfo;
        private final AtomicInteger _nUserInfo = new AtomicInteger( );
        private volatile int _nRefuseFrom = Integer.MAX_VALUE;
        private volatile String _strGivenName = "Before";
        private volatile CountDownLatch _simultaneous;
        private volatile long _nWaitMs = SECOND_CALL_WAIT_MS;

        Provider( ) throws IOException
        {
            _server = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
            _server.setExecutor( _executor );
            _server.createContext( "/token", this::token );
            _server.createContext( "/userinfo", this::userInfo );
            _server.start( );
        }

        String url( String strPath )
        {
            return "http://localhost:" + _server.getAddress( ).getPort( ) + strPath;
        }

        void stop( )
        {
            _server.stop( 0 );
            _executor.shutdownNow( );
        }

        Token newToken( )
        {
            Token token = new Token( );
            token.setAccessToken( "test-access-" + _nNumber.incrementAndGet( ) );
            token.setExpiresIn( 300 );
            token.setRefreshToken( newRefreshToken( ) );
            return token;
        }

        private synchronized String newRefreshToken( )
        {
            String strToken = "test-refresh-" + _nNumber.incrementAndGet( );
            _listValid.clear( );
            _listValid.add( strToken );
            return strToken;
        }

        private void token( HttpExchange exchange ) throws IOException
        {
            String strBody = URLDecoder.decode( new String( exchange.getRequestBody( ).readAllBytes( ), StandardCharsets.UTF_8 ), StandardCharsets.UTF_8 );
            int nCall = _nRefresh.incrementAndGet( );
            CountDownLatch simultaneous = _simultaneous;
            if ( simultaneous != null )
            {
                simultaneous.countDown( );
                try
                {
                    simultaneous.await( _nWaitMs, TimeUnit.MILLISECONDS );
                }
                catch( InterruptedException e )
                {
                    Thread.currentThread( ).interrupt( );
                }
            }

            int nStatus = 200;
            String strAnswer;
            synchronized( this )
            {
                boolean bValid = _listValid.stream( ).anyMatch( t -> List.of( strBody.split( "&" ) ).contains( "refresh_token=" + t ) );
                if ( !bValid || nCall >= _nRefuseFrom )
                {
                    _nRefused.incrementAndGet( );
                    nStatus = 400;
                    strAnswer = "{\"error\":\"invalid_grant\"}";
                }
                else
                {
                    strAnswer = "{\"access_token\":\"test-access-" + _nNumber.incrementAndGet( ) + "\",\"token_type\":\"Bearer\",\"expires_in\":300"
                            + ( _bRotation ? ",\"refresh_token\":\"" + newRefreshToken( ) + "\"" : "" ) + "}";
                }
            }
            answer( exchange, nStatus, strAnswer );
        }

        private void userInfo( HttpExchange exchange ) throws IOException
        {
            _nUserInfo.incrementAndGet( );
            if ( _duringUserInfo != null )
            {
                _duringUserInfo.run( );
            }
            if ( _bUserInfoFails )
            {
                answer( exchange, 500, "{}" );
                return;
            }
            answer( exchange, 200, _strUserInfo != null ? _strUserInfo : "{\"uid\":\"" + USER + "\",\"prenom\":\"" + _strGivenName + "\"}" );
        }

        private static void answer( HttpExchange exchange, int nStatus, String strBody ) throws IOException
        {
            byte [ ] body = strBody.getBytes( StandardCharsets.UTF_8 );
            exchange.getResponseHeaders( ).add( "Content-Type", "application/json" );
            exchange.sendResponseHeaders( nStatus, body.length );
            exchange.getResponseBody( ).write( body );
            exchange.close( );
        }
    }
}

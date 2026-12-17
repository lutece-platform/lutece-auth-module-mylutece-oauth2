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
package fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.LoggerConfig;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.BackUrlTokenService;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2Service;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.web.MyluteceOauth2Filter;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpServletResponse;
import jakarta.enterprise.inject.Vetoed;
import jakarta.inject.Inject;

/**
 * Callback of the prompt=none flow (error login_required): the bck_prompt_url parameter is followed only when it is a token signed by
 * {@link BackUrlTokenService}, and the values read from the request are not logged as errors nor written as such in the log (LUT-32879)
 */
public class AuthDataClientBackUrlTest extends LuteceTestCase
{
    private static final String FORGED_MARKER = "evil.example";

    @Inject
    private Oauth2Service _oauth2Service;
    @Inject
    private BackUrlTokenService _backUrlTokenService;

    @Vetoed
    private static class RedirectResponse extends MockHttpServletResponse
    {
        private String _strRedirectUrl;

        @Override
        public String encodeRedirectURL( String strUrl )
        {
            // the mock answers null
            return strUrl;
        }

        @Override
        public void sendRedirect( String strUrl ) throws IOException
        {
            _strRedirectUrl = strUrl;
        }
    }

    @Vetoed
    private static class ListAppender extends AbstractAppender
    {
        private final List<LogEvent> _listEvents = new ArrayList<>( );

        ListAppender( )
        {
            super( "AuthDataClientBackUrlTest", null, null, true, Property.EMPTY_ARRAY );
        }

        @Override
        public void append( LogEvent event )
        {
            _listEvents.add( event.toImmutable( ) );
        }
    }

    /**
     * Call handleError and capture the log events
     *
     * @param request
     *            the request
     * @param response
     *            the response
     * @param strError
     *            the error
     * @return the log events
     */
    private List<LogEvent> handleErrorAndCaptureLogs( MockHttpServletRequest request, RedirectResponse response, String strError )
    {
        LoggerContext context = (LoggerContext) LogManager.getContext( false );
        LoggerConfig root = context.getConfiguration( ).getRootLogger( );
        ListAppender appender = new ListAppender( );
        appender.start( );
        root.addAppender( appender, Level.ALL, null );
        context.updateLoggers( );

        try
        {
            new AuthDataClient( _oauth2Service ).handleError( request, response, strError );
        }
        finally
        {
            root.removeAppender( appender.getName( ) );
            context.updateLoggers( );
            appender.stop( );
        }

        return appender._listEvents;
    }

    /**
     * @param listEvents
     *            the log events
     * @return true if one event is an ERROR or contains the forged value
     */
    private static boolean hasErrorOrForgedValue( List<LogEvent> listEvents )
    {
        return listEvents.stream( ).anyMatch( e -> e.getLevel( ).isMoreSpecificThan( Level.ERROR )
                || e.getMessage( ).getFormattedMessage( ).contains( FORGED_MARKER ) );
    }

    /**
     * An unsigned bck_prompt_url (here a scheme in upper case, accepted by the redirect deny-list) is not followed: redirect to the portal root, no
     * ERROR and no raw value in the log
     */
    @Test
    public void testUnsignedBackUrlFallsBackToPortalRoot( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        request.setParameter( MyluteceOauth2Filter.PARAM_BACK_PROMPT_URL, "HTTPS:" + FORGED_MARKER + "/x" );
        RedirectResponse response = new RedirectResponse( );

        List<LogEvent> listEvents = handleErrorAndCaptureLogs( request, response, AuthDataClient.ERROR_TYPE_LOGIN_REQUIRED );

        assertNotNull( response._strRedirectUrl );
        assertTrue( response._strRedirectUrl.startsWith( AppPathService.getAbsoluteUrl( request, AppPathService.getRootForwardUrl( ) ) ),
                response._strRedirectUrl );
        assertFalse( response._strRedirectUrl.contains( FORGED_MARKER ), response._strRedirectUrl );
        assertFalse( hasErrorOrForgedValue( listEvents ), "the forged bck_prompt_url is logged as an ERROR or written in the log" );
    }

    /**
     * A bck_prompt_url signed by the filter is followed
     */
    @Test
    public void testSignedBackUrlIsFollowed( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        String strUrl = AppPathService.getBaseUrl( request ) + "jsp/site/Portal.jsp?page=oauth2test";
        request.setParameter( MyluteceOauth2Filter.PARAM_BACK_PROMPT_URL, _backUrlTokenService.buildToken( strUrl ) );
        RedirectResponse response = new RedirectResponse( );

        handleErrorAndCaptureLogs( request, response, AuthDataClient.ERROR_TYPE_LOGIN_REQUIRED );

        assertNotNull( response._strRedirectUrl );
        assertTrue( response._strRedirectUrl.startsWith( strUrl ), response._strRedirectUrl );
    }

    /**
     * @param listEvents
     *            the log events
     * @param strText
     *            the expected text
     * @return true if one WARN event contains the text
     */
    private static boolean hasWarnWith( List<LogEvent> listEvents, String strText )
    {
        return listEvents.stream( ).anyMatch( e -> Level.WARN.equals( e.getLevel( ) ) && e.getMessage( ).getFormattedMessage( ).contains( strText ) );
    }

    /**
     * The error parameter of the callback is read from the request: a forged value is logged at WARN with its length only, never as an ERROR nor raw
     */
    @Test
    public void testForgedErrorIsNotLoggedRaw( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        RedirectResponse response = new RedirectResponse( );
        String strForged = "x\r\n[ERROR] forged line " + FORGED_MARKER;

        List<LogEvent> listEvents = handleErrorAndCaptureLogs( request, response, strForged );

        assertNotNull( response._strRedirectUrl );
        assertFalse( hasErrorOrForgedValue( listEvents ), "the forged error is logged as an ERROR or written in the log" );
        assertTrue( hasWarnWith( listEvents, "(" + strForged.length( ) + " characters)" ), "no WARN with the length of the forged error" );
    }

    /**
     * An OAuth error code of the provider stays visible for the operators: logged at WARN with its value, not as an ERROR
     */
    @Test
    public void testProviderErrorCodeIsLoggedAtWarn( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        RedirectResponse response = new RedirectResponse( );

        List<LogEvent> listEvents = handleErrorAndCaptureLogs( request, response, "access_denied" );

        assertNotNull( response._strRedirectUrl );
        assertTrue( hasWarnWith( listEvents, "access_denied" ), "the provider error code is not logged at WARN" );
        assertFalse( listEvents.stream( ).anyMatch( e -> e.getLevel( ).isMoreSpecificThan( Level.ERROR ) ), "the provider error code is logged as an ERROR" );
    }

    /**
     * Neutralization of a logged value: an OAuth error code is kept, anything else is replaced by its length
     */
    @Test
    public void testNeutralizeLoggedValue( )
    {
        assertEquals( "access_denied", AuthDataClient.neutralizeLoggedValue( "access_denied" ) );
        assertEquals( "null", AuthDataClient.neutralizeLoggedValue( null ) );
        assertEquals( "(6 characters)", AuthDataClient.neutralizeLoggedValue( "a\r\nb c" ) );
    }
}

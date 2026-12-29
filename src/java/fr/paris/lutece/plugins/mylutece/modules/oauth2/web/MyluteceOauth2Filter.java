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
package fr.paris.lutece.plugins.mylutece.modules.oauth2.web;

import fr.paris.lutece.portal.service.security.SecurityRefusalLog;
import java.io.IOException;
import java.io.Serializable;
import java.net.URLEncoder;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.AuthDataClient;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2Authentication;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2User;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.BackUrlTokenService;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.MyluteceOauth2Plugin;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2LuteceUserSessionService;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.plugin.PluginService;
import fr.paris.lutece.portal.service.security.LuteceUser;
import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;
import fr.paris.lutece.portal.web.PortalJspBean;
import fr.paris.lutece.util.url.UrlItem;

/**
 * ParisConnectLuteceFilters
 *
 */
@ApplicationScoped
// REQUEST and FORWARD, as the v7 pluginsFilters chain: the site root forwards to Portal.jsp (index.jsp), and the
// refresh token check must run there too, or a page of the signed-out user is shown again after the logout.
@WebFilter( filterName = "Mylutece Oauth2 Filter", urlPatterns = "/jsp/site/*", dispatcherTypes = { DispatcherType.REQUEST, DispatcherType.FORWARD } )
public class MyluteceOauth2Filter implements Filter, Serializable
{
    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger( Constants.LOGGER_OAUTH2 );

    /**
     * Ends the session of a user whose tokens cannot be renewed
     */
    private static void endSession( HttpServletRequest request, String strReason )
    {
        SecurityRefusalLog.log( SecurityRefusalLog.EVENT_SESSION_ENDED, strReason, SecurityRefusalLog.frontOfficeAccount( request ), request, "oauth2" );
        SecurityService.getInstance( ).logoutUser( request );
    }

    public static final String SESSION_MYLUTECE_OAUTH2_FILTER_ENABLE = "enable";
    public static final String PARAM_PROMPT_NONE = "prompt=none";
    public static final String PARAM_BACK_PROMPT_URL = "bck_prompt_url";

    private static final String PROPERTY_USE_PROMPT_NONE = "mylutece-oauth2.usePromptNone";
    private static final String PROPERTY_USE_PROMPT_NONE_WHITE_LISTING_URLS = "mylutece-oauth2.usePromptNoneWhiteListingUrls";
    private static final String PROPERTY_USE_PROMPT_NONE_WHITE_LISTING_HEADERS = "mylutece-oauth2.usePromptNoneWhiteListingHeaders";

    private static final String PROPERTY_VALIDATE_REFRESH_TOKEN = "mylutece-oauth2.validateRefreshToken";
    private static final String URL_INTERROGATIVE = "?";
    private static final String URL_AMPERSAND = "&";
    private static final String URL_EQUAL = "=";
    private static final String URL_STAR = "*";
    private static final String SEPARATOR = ",";

    @Inject
    @ConfigProperty( name = PROPERTY_USE_PROMPT_NONE ,defaultValue = "false" )
    private boolean _bUsePromptNone;
    @Inject
    @ConfigProperty( name = PROPERTY_VALIDATE_REFRESH_TOKEN  ,defaultValue = "true" )
    private boolean _bValidateRefreshToken;
    @Inject
    @ConfigProperty(name = PROPERTY_USE_PROMPT_NONE_WHITE_LISTING_URLS)
    private Optional<String> _strTabWhiteListingUrls;
    @Inject
    @ConfigProperty(name = PROPERTY_USE_PROMPT_NONE_WHITE_LISTING_HEADERS)
    Optional<String> _strTabWhiteListingHeaders;

    private List<String> _listUsePromptWhiteUrls;
    private Map<String, List<String>> _mapUsePromptWhiteHeaders;
    @Inject
    @Named("mylutece-oauth2.authentication")
    Oauth2Authentication _oauth2Authentication;
    @Inject
    TokenService _tokenService ;
    @Inject
    Oauth2LuteceUserSessionService _oauth2LuteceUserSessionService;
    @Inject
    BackUrlTokenService _backUrlTokenService;
  

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public void destroy( )
    {
        // nothing
    }

    /**
     *
     * {@inheritDoc}
     */
    @SuppressWarnings( "deprecation" )
    @Override
    public void doFilter( ServletRequest servletRequest, ServletResponse response, FilterChain chain ) throws IOException, ServletException
    {
        if ( !PluginService.isPluginEnable( MyluteceOauth2Plugin.PLUGIN_NAME ) )
        {
            chain.doFilter( servletRequest, response );
            return;
        }

        HttpServletRequest request = (HttpServletRequest) servletRequest;
        HttpServletResponse resp = (HttpServletResponse) response;
        if ( request != null && "GET".equals( request.getMethod( ) ) )
        {
            LuteceUser user = SecurityService.getInstance( ).getRegisteredUser( request );

            if ( user == null && isUsePomptNoneForRequest( request ) )
            {
                HttpSession session = request.getSession( true );

                if ( ( session.getAttribute( AuthDataClient.SESSION_ERROR_LOGIN ) == null && request.getParameter( AuthDataClient.PARAM_ERROR_LOGIN ) == null )
                        || session.getAttribute( AuthDataClient.SESSION_ERROR_LOGIN ) != null
                                && session.getAttribute( AuthDataClient.SESSION_ERROR_LOGIN ).equals( AuthDataClient.REINIT_ERROR_LOGIN ) )
                {
                    session.setAttribute( AuthDataClient.SESSION_ERROR_LOGIN, "" );
                    String strRedirectLoginUrl = PortalJspBean.redirectLogin( request );
                    String strNextUrl=PortalJspBean.getLoginNextUrl(request);
                    // The back url is transported as a server-signed (HMAC) token to prevent open redirect on the callback side
                    String strBackUrlToken=URLEncoder.encode( _backUrlTokenService.buildToken( strNextUrl ), "UTF-8" );

                    resp.sendRedirect( strRedirectLoginUrl + "&" + "complementary_parameter=" + URLEncoder.encode( PARAM_PROMPT_NONE , "UTF-8" ) +"&" +PARAM_BACK_PROMPT_URL+"="+strBackUrlToken);
                    
                    

                    return;
                }

                session.setAttribute( AuthDataClient.SESSION_ERROR_LOGIN, AuthDataClient.REINIT_ERROR_LOGIN );
            }
            else
                if ( _bValidateRefreshToken && user instanceof Oauth2User )
                {
                    Oauth2User oauth2User = (Oauth2User) user;
                    if ( oauth2User.getToken( ) != null && oauth2User.getToken( ).getRefreshToken( ) != null )
                    {
                        Token token = _tokenService.getTokenByRefreshToken( oauth2User.getToken( ).getRefreshToken( ) );
                        if ( token == null )
                        {
                            // the reason is written by TokenService
                            endSession( request, "refresh_failed" );
                        }
                        else
                        {
                            oauth2User.setToken( token );
                        }
                    }
                    else
                    {
                        endSession( request, "no_refresh_token" );
                    }
                }
            if ( !_oauth2LuteceUserSessionService.isLuteceUserUpToDate( request.getSession( false ) ) )
            {


                user = _oauth2Authentication.getHttpAuthenticatedUser( request );

                if ( user != null )
                {
                    SecurityService.getInstance( ).registerUser( request, user );
                }

            }

        }

        chain.doFilter( servletRequest, response );
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public void init( FilterConfig config ) throws ServletException
    {

    }

    @PostConstruct
    private void init( )
    {
        if ( _strTabWhiteListingUrls.isPresent( ) )
        {
            String strTabWhiteListingUrls = _strTabWhiteListingUrls.get( );
            if ( StringUtils.isNotBlank( strTabWhiteListingUrls ) )
            {
                _listUsePromptWhiteUrls = Arrays.asList( strTabWhiteListingUrls.split( SEPARATOR ) );
            }
        }
        if ( _strTabWhiteListingHeaders.isPresent( ) )
        {
            String strTabWhiteListingHeaders = _strTabWhiteListingHeaders.get( );
            if ( StringUtils.isNotBlank( strTabWhiteListingHeaders ) )
            {
                _mapUsePromptWhiteHeaders = new HashMap<String, List<String>>( );
                Arrays.asList( strTabWhiteListingHeaders.split( SEPARATOR ) ).stream( ).forEach( x -> _mapUsePromptWhiteHeaders.put( x,
                        Arrays.asList( AppPropertiesService.getProperty( PROPERTY_USE_PROMPT_NONE_WHITE_LISTING_HEADERS + "." + x, "" ).split( SEPARATOR ) ) ) );
            }
        }

    }

    private boolean isUsePomptNoneForRequest( HttpServletRequest request )
    {
        boolean bReturn = true;
        if ( _bUsePromptNone )
        {
            // test headers white list
            if ( _mapUsePromptWhiteHeaders != null && _mapUsePromptWhiteHeaders.size( ) > 0 )
            {
                bReturn = !_mapUsePromptWhiteHeaders.keySet( ).stream( ).anyMatch( x -> request.getHeader( x ) != null
                        && _mapUsePromptWhiteHeaders.get( x ).stream( ).anyMatch( v -> v.equalsIgnoreCase( request.getHeader( x ) ) ) );

            }
            // test url white List
            if ( bReturn && _listUsePromptWhiteUrls != null && _listUsePromptWhiteUrls.size( ) > 0 )
            {
                bReturn = !_listUsePromptWhiteUrls.stream( ).anyMatch( x -> matchUrl( request, x ) );
            }

        }
        else
        {
            bReturn = false;
        }

        return bReturn;

    }

    /**
     * method to test if the URL matches the pattern
     * 
     * @param request
     *            the request
     * @param strUrlPatern
     *            the pattern
     * @return true if the URL matches the pattern
     */
    private boolean matchUrl( HttpServletRequest request, String strUrlPatern )
    {
        boolean bMatch = false;

        if ( strUrlPatern != null )
        {
            UrlItem url = new UrlItem( getResquestedUrl( request ) );

            if ( strUrlPatern.contains( URL_INTERROGATIVE ) )
            {
                for ( String strParamPatternValue : strUrlPatern.substring( strUrlPatern.indexOf( URL_INTERROGATIVE ) + 1 ).split( URL_AMPERSAND ) )
                {
                    String [ ] arrayPatternParamValue = strParamPatternValue.split( URL_EQUAL );

                    if ( ( arrayPatternParamValue != null ) && ( request.getParameter( arrayPatternParamValue [0] ) != null ) )
                    {
                        url.addParameter( arrayPatternParamValue [0], request.getParameter( arrayPatternParamValue [0] ) );
                    }
                }
            }

            if ( strUrlPatern.contains( URL_STAR ) )
            {
                String strUrlPaternLeftEnd = strUrlPatern.substring( 0, strUrlPatern.indexOf( URL_STAR ) );
                String strAbsoluteUrlPattern = getAbsoluteUrl( request, strUrlPaternLeftEnd );
                bMatch = url.getUrl( ).startsWith( strAbsoluteUrlPattern );
            }
            else
            {
                String strAbsoluteUrlPattern = getAbsoluteUrl( request, strUrlPatern );
                bMatch = url.getUrl( ).equals( strAbsoluteUrlPattern );
            }
        }

        return bMatch;
    }

    /**
     * Returns the absolute url corresponding to the given one, if the later was found to be relative. An url starting with "http://" is absolute. A relative
     * url should be given relatively to the webapp root.
     *
     * @param request
     *            the http request (provides the base path if needed)
     * @param strUrl
     *            the url to transform
     * @return the corresonding absolute url
     *
     */
    private String getAbsoluteUrl( HttpServletRequest request, String strUrl )
    {
        if ( ( strUrl != null ) && !strUrl.startsWith( "http://" ) && !strUrl.startsWith( "https://" ) )
        {
            return AppPathService.getBaseUrl( request ) + strUrl;
        }
        else
        {
            return strUrl;
        }
    }

    /**
     * Return the absolute representation of the requested url
     *
     * @param request
     *            the http request (provides the base path if needed)
     * @return the requested url has a string
     *
     */
    private String getResquestedUrl( HttpServletRequest request )
    {
        return AppPathService.getBaseUrl( request ) + request.getServletPath( ).substring( 1 );
    }

}

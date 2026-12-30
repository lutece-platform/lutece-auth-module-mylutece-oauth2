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
package fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication;

import fr.paris.lutece.plugins.oauth2.web.Constants;
import java.io.IOException;
import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import jakarta.enterprise.inject.spi.CDI;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import jakarta.inject.Inject;

import org.apache.commons.lang3.StringUtils;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.BackUrlTokenService;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2Service;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.web.MyluteceOauth2Filter;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.AbstractDataClient;
import fr.paris.lutece.plugins.oauth2.service.OauthUtils;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.web.PortalJspBean;

/**
 * UserInfoDataClient
 */
public class AuthDataClient extends AbstractDataClient implements Serializable
{
    private static final long serialVersionUID = 1L;

    public static final String ERROR_TYPE_LOGIN_REQUIRED = "login_required";
    public static final String REINIT_ERROR_LOGIN = "reinit_error_login";
    public static final String SESSION_ERROR_LOGIN = "session_error_login";
    public static final String PARAM_ERROR_LOGIN = "error_login";
    public static final String PARAM_NEXT_URL = "next_url";
    public static final String ERROR_TYPE_USERINFO = "ERROR_RETRIEVING_USER_INFO";
    public static final String ERROR_TYPE_NO_USER_IDENTIFIER = "ERROR_NO_USER_IDENTIFIER";
    private static final Pattern PATTERN_LOGGABLE_ERROR_CODE = Pattern.compile( "[A-Za-z0-9_.-]{1,64}" );
    private static ObjectMapper _mapper;
    private Oauth2Service _Oauth2Service;

    static
    {
        _mapper = new ObjectMapper( );
        _mapper.disable( DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES );
    }

  public AuthDataClient( Oauth2Service oauth2Service )
  {
      _Oauth2Service = oauth2Service;
  }

public AuthDataClient( )
{

}


    /**
     * {@inheritDoc }
     */
    @Override
    public void handleToken( Token token, HttpServletRequest request, HttpServletResponse response )
    {
        try
        {
            String strUserInfo = getData( token );

            if ( strUserInfo == null )
            {
                // getData has already logged the HTTP error of the userinfo endpoint
                handleError( request, response, ERROR_TYPE_USERINFO );
                return;
            }

            Map<String, Object> mapUserInfo = parse( strUserInfo );

            if ( _Oauth2Service.processAuthentication( request, mapUserInfo, token ) == null )
            {
                // no user identifier in the userinfo: the sign-in failed, it must not end as a success
                handleError( request, response, ERROR_TYPE_NO_USER_IDENTIFIER );
                return;
            }

            _Oauth2Service.redirect( request, response );

        }
        catch( IOException ex )
        {
            _logger.error( "Error processing the UserInfo: {} ({})", OauthUtils.reason( ex ), ex.getClass( ).getSimpleName( ) );
        }
    }

    /**
     * Loads the attributes of a signed-in user again from the userinfo endpoint
     *
     * @param token
     *            the token of the user
     * @return the attributes, or null if the endpoint did not answer: the error is already in the log
     * @throws IOException
     *             if the answer can not be read
     */
    public Map<String, Object> getUserInfoAgain( Token token ) throws IOException
    {
        String strUserInfo = getDataAgain( token );

        return strUserInfo != null ? parse( strUserInfo ) : null;
    }

    /**
     * Neutralize a value read from the request before it is logged: an OAuth error code (letters, digits, '_', '-', '.', at most 64 characters) is kept, any
     * other value is replaced by its length
     *
     * @param strValue
     *            the value read from the request
     * @return the value to log
     */
    static String neutralizeLoggedValue( String strValue )
    {
        if ( strValue == null )
        {
            return "null";
        }

        return PATTERN_LOGGABLE_ERROR_CODE.matcher( strValue ).matches( ) ? strValue : "(" + strValue.length( ) + " characters)";
    }

    /**
     * parse the JSON for a token
     * 
     * @param strJson
     *            The JSON
     * @return The UserInfo
     * @throws java.io.IOException
     *             if an error occurs
     */
    Map<String, Object> parse( String strJson ) throws IOException
    {
        TypeReference<HashMap<String, Object>> typeRef = new TypeReference<HashMap<String, Object>>( )
        {
        };

        return _mapper.readValue( strJson, typeRef );
    }

    @Override
    public void handleError( HttpServletRequest request, HttpServletResponse response, String strError )
    {

        HttpSession session = request.getSession( true );
      

        if ( AuthDataClient.ERROR_TYPE_LOGIN_REQUIRED.equals( strError ) )
        {

            try
            {

                String strLoginNextUrl = PortalJspBean.getLoginNextUrl( request );
                // if the is not next url in session get default next Url
               
                if ( StringUtils.isEmpty(strLoginNextUrl)  )
                {
                    // The back url is carried as a server-signed (HMAC) token : a forged or tampered value fails
                    // verification and is rejected, which prevents open redirect independently of the redirect deny-list configuration.
                    String strBackUrlToken = request.getParameter( MyluteceOauth2Filter.PARAM_BACK_PROMPT_URL );
                    // AuthDataClient is built by a producer method (new), so the bean is looked up rather than injected
                    strLoginNextUrl = CDI.current( ).select( BackUrlTokenService.class ).get( ).verifyToken( strBackUrlToken, request );
                    if ( strLoginNextUrl == null )
                    {
                        if ( StringUtils.isNotEmpty( strBackUrlToken ) )
                        {
                            // the value comes from the request (possibly from an attacker): only its length is logged, and not as an error
                            _logger.debug( "Oauth2 - bck_prompt_url rejected (not signed, tampered, expired or unsafe, length {}): redirect to the portal root",
                                    strBackUrlToken.length( ) );
                        }
                        strLoginNextUrl = AppPathService.getAbsoluteUrl( request, AppPathService.getRootForwardUrl( ) );
                    }
                }
                
                
                if ( StringUtils.isEmpty(strLoginNextUrl) )
                {
                    strLoginNextUrl = AppPathService.getAbsoluteUrl( request, AppPathService.getRootForwardUrl( ) );
                }
                
                    
               
                
                strLoginNextUrl = response.encodeRedirectURL( strLoginNextUrl );
                // if SESSION_ERROR_LOGIN attribute is not store in session added this information in the redirect url
                if ( strLoginNextUrl != null && session.getAttribute( AuthDataClient.SESSION_ERROR_LOGIN ) == null )
                {
                    if ( strLoginNextUrl.contains( "?" ) )
                    {
                        strLoginNextUrl += "&";
                    }
                    else
                    {
                        strLoginNextUrl += "?";

                    }
                    strLoginNextUrl += AuthDataClient.PARAM_ERROR_LOGIN + "=" + AuthDataClient.ERROR_TYPE_LOGIN_REQUIRED;
                }
                
                session.setAttribute( SESSION_ERROR_LOGIN, strError );
                response.sendRedirect( strLoginNextUrl );
            }
            catch( IOException e )
            {
                _logger.debug( "Oauth2 - the redirect was not sent to the visitor", e );
            }

        }
        else
        {
            try
            {

                if ( ERROR_TYPE_USERINFO.equals( strError ) || ERROR_TYPE_NO_USER_IDENTIFIER.equals( strError )
                        || StringUtils.startsWith( strError, Constants.ERROR_TYPE_RETRIEVING_TOKEN ) || Constants.ERROR_TYPE_RETRIEVING_AUTHORIZATION_CODE.equals( strError ) )
                {
                    // errors raised by this module or by plugin-oauth2, already logged where they happen
                    _logger.debug( "Oauth 2 error {} redirect on default url", strError );
                }
                else
                {
                    // the error parameter of the callback is read from the request, before any state check: it may come from an attacker.
                    // WARN keeps a real error of the provider (access_denied, server_error...) visible, never with the raw value
                    _logger.warn( "Oauth 2 error {} redirect on default url", neutralizeLoggedValue( strError ) );
                }

                response.sendRedirect( AppPathService.getAbsoluteUrl( request, AppPathService.getRootForwardUrl( ) ) );
            }
            catch( IOException e )
            {
                _logger.debug( "Oauth2 - the redirect was not sent to the visitor", e );
            }
        }
    }

}

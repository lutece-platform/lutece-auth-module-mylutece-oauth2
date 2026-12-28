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

import java.io.IOException;
import java.io.Serializable;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.security.auth.login.LoginException;
import jakarta.servlet.http.HttpServletRequest;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;

import fr.paris.lutece.plugins.mylutece.authentication.PortalAuthentication;
import fr.paris.lutece.plugins.mylutece.business.LuteceUserAttributeDescription;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.service.Oauth2Service;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.service.OauthUtils;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.portal.service.security.LoginRedirectException;
import fr.paris.lutece.portal.service.security.LuteceUser;
import fr.paris.lutece.portal.service.security.SecurityService;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;

/**
 * The Class provides an implementation of the inherited abstract class PortalAuthentication based on OpenID
 */
@ApplicationScoped
@Named( "mylutece-oauth2.authentication" )
public class Oauth2Authentication extends PortalAuthentication implements Serializable
{
    private static final Logger LOGGER = LogManager.getLogger( );
    ////////////////////////////////////////////////////////////////////////////////////////////////
    // Constants
    private static final String PROPERTY_AUTH_SERVICE_NAME = "mylutece-oauth2.service.name";
    private static final String CONSTANT_PATH_ICON = "images/local/skin/plugins/mylutece/modules/oauth2/oauth2.png";
    private static final String PLUGIN_NAME = "mylutece-oauth2";
    private static final String URL_CALLBACK = "servlet/plugins/oauth2/callback";
    private static final String PARAMETER_DATA_CLIENT = "data_client";
    private static final long serialVersionUID = 1L;
    
    @Inject
    private Oauth2Service _oauth2Service;
    @Inject
    private TokenService _tokenService;
    @Inject
    @Named( "mylutece-oauth2.authDataClient" )
    private AuthDataClient _authDataClient;
   

    /**
     * Gets the Authentification service name
     *
     * @return The name of the authentication service
     */
    @Override
    public String getAuthServiceName( )
    {
        return AppPropertiesService.getProperty( PROPERTY_AUTH_SERVICE_NAME );
    }

    /**
     * Gets the Authentification type
     *
     * @param request
     *            The HTTP request
     * @return The type of authentication
     */
    @Override
    public String getAuthType( HttpServletRequest request )
    {
        return HttpServletRequest.BASIC_AUTH;
    }

    /**
     * This methods checks the login info in the LDAP repository
     *
     *
     * @return A LuteceUser object corresponding to the login
     * @param strUserName
     *            The username
     * @param strUserPassword
     *            The password
     * @param request
     *            The HttpServletRequest
     * @throws LoginRedirectException
     *             This exception is used to redirect the authentication to the provider
     * @throws LoginException
     *             The LoginException
     */
    @Override
    public LuteceUser processLogin( String strUserName, String strUserPassword, HttpServletRequest request ) throws LoginException, LoginRedirectException
    {
        LuteceUser user = getHttpAuthenticatedUser( request );

        if ( user == null )
        {
            // Not signed in yet: the callback of the OAuth2 plugin starts the sign-in at the provider
            throw new LoginRedirectException( AppPathService.getBaseUrl( request ) + getDoLoginUrl( ) );
        }

        return user;
    }

    /**
     * This methods logout the user
     *
     * @param user
     *            The user
     */
    @Override
    public void logout( LuteceUser user )
    {
    }

    /**
     * This method returns an anonymous Lutece user
     *
     * @return An anonymous Lutece user
     */
    @Override
    public LuteceUser getAnonymousUser( )
    {
        return new Oauth2User( LuteceUser.ANONYMOUS_USERNAME, null, this );
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public String getIconUrl( )
    {
        return CONSTANT_PATH_ICON;
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public String getName( )
    {
        return PLUGIN_NAME;
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public String getPluginName( )
    {
        return PLUGIN_NAME;
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public boolean isDelegatedAuthentication( )
    {
        return true;
    }

    /**
     * Returns the callback of the OAuth2 plugin with the data client of the module, which starts the sign-in at the
     * provider
     *
     * @return The URL
     */
    @Override
    public String getDoLoginUrl( )
    {
        return URL_CALLBACK + "?" + PARAMETER_DATA_CLIENT + "=" + _authDataClient.getName( );
    }

    /**
     *
     * {@inheritDoc}
     */
    @Override
    public boolean isMultiAuthenticationSupported( )
    {
        return false;
    }

    /**
     * Returns a Lutece user object if the user is already authenticated by Openam
     * 
     * @param request
     *            The HTTP request
     * @return Returns A Lutece User or null if there no user authenticated
     */
    @Override
    public LuteceUser getHttpAuthenticatedUser( HttpServletRequest request )
    {
        LuteceUser user = null;
        user = SecurityService.getInstance( ).getRegisteredUser( request );
        // Reload User if info
        if ( user != null && user instanceof Oauth2User )
        {
            Oauth2User userOauth = (Oauth2User) user;
            if ( userOauth.getToken( ).getRefreshToken( ) != null )
            {

                 Token token = _tokenService.getTokenByRefreshToken( userOauth.getToken( ).getRefreshToken( ) );
                try
                {
                    Map<String, Object> mapUserInfo = _authDataClient.parse( _authDataClient.getData( token ) );
                    return _oauth2Service.processAuthentication( request, mapUserInfo, token );

                }
                catch( IOException e )
                {
                    LOGGER.error( "Error retrieving the user info with the refresh token: {} ({})", OauthUtils.reason( e ), e.getClass( ).getSimpleName( ) );
                }

            }
            // userOauth.getToken( )
            // // add Openam LuteceUser session
            // OpenamLuteceUserSessionService.getInstance( ).addLuteceUserSession( user.getName( ), request.getSession( true ).getId( ) );
            // }
        }

        return user;
    }
    
    
    

    /**
     * {@inheritDoc}
     */
    @Override
   public List<LuteceUserAttributeDescription> getLuteceUserAttributesProvided(Locale locale)
    {
    	
    	return _oauth2Service.getLuteceUserAttributesProvided(locale);
    }
}

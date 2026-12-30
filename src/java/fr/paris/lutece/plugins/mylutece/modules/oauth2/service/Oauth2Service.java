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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Map.Entry;
import java.util.Optional;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.annotation.PostConstruct;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import fr.paris.lutece.plugins.mylutece.authentication.MultiLuteceAuthentication;
import fr.paris.lutece.plugins.mylutece.business.LuteceUserAttributeDescription;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2Authentication;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2User;
import fr.paris.lutece.plugins.mylutece.service.MyLuteceUserService;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.portal.service.security.LuteceUser;
import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.web.PortalJspBean;
import fr.paris.lutece.util.http.LogFacts;
import fr.paris.lutece.util.http.SecurityUtil;

// TODO: Auto-generated Javadoc
/**
 * France Connect Service.
 */
@ApplicationScoped
public class Oauth2Service
{
    private static final Logger LOGGER = LogManager.getLogger( );
    /** The Constant LOGGER_NAME. */
    private static final String LOGGER_NAME = "lutece.oauth2";
    
    /** The logger. */
    private static final Logger _logger = LogManager.getLogger( LOGGER_NAME );
    
    /**
     * Default constructor for CDI
     */
    public Oauth2Service( )
    {
        // Default constructor
    }

    /** The Constant _authService. */
    @Inject
    @Named( "mylutece-oauth2.authentication" )
    private Oauth2Authentication _authService;
    
    @Inject
    @Named( "mylutece-oauth2.oauth2LuteceUserSessionService" )
    private IOauth2LuteceUserSessionService _luteceUserSessionService;
    
    /** The Constant PROPERTY_USER_KEY_NAME. */
    private static final String PROPERTY_USER_KEY_NAME = "mylutece-oauth2.attributeKeyUsername";

    /** The Constant PROPERTY_USER_MAPPING_ATTRIBUTES. */
    private static final String PROPERTY_USER_MAPPING_ATTRIBUTES = "mylutece-oauth2.userMappingAttributes";

    /** The Constant PROPERTY_IDENTITY_ATTRIBUTE_KEY. */
    private static final String PROPERTY_IDENTITY_ATTRIBUTE_KEY = "mylutece-oauth2.attributeIdentityKey";

    /** The Constant TOKEN_SUBJECT. */
    private static final String TOKEN_SUBJECT = "sub";

    /** The Constant CONSTANT_LUTECE_USER_PROPERTIES_PATH. */
    private static final String CONSTANT_LUTECE_USER_PROPERTIES_PATH = "mylutece-oauth2.attribute";

    @Inject
    @ConfigProperty(name = PROPERTY_USER_KEY_NAME)
    private  Optional<String> _strTabUserKey;
    @Inject
    @ConfigProperty(name = PROPERTY_USER_MAPPING_ATTRIBUTES)
    private Optional<String> _strTabUserMappingAttributes;


    /** The attribute user mapping. */
    private Map<String, List<String>> ATTRIBUTE_USER_MAPPING;

    /** The attribute user key name. */
    private  String [ ] ATTRIBUTE_USER_KEY_NAME;

    /** The Constant SEPARATOR. */
    private static final String SEPARATOR = ",";

    /**
     * Initialization method called after construction.
     */
    @PostConstruct
    public void init( )
    {
     

        ATTRIBUTE_USER_MAPPING = new HashMap<String, List<String>>( );

        if ( _strTabUserKey.isPresent( ) && StringUtils.isNotBlank( _strTabUserKey.get( ) ) )
        {
            ATTRIBUTE_USER_KEY_NAME = _strTabUserKey.get( ).split( SEPARATOR );
        }

        if ( _strTabUserMappingAttributes.isPresent( ) && StringUtils.isNotBlank( _strTabUserMappingAttributes.get( ) ) )
        {

            String [ ] tabUserProperties = _strTabUserMappingAttributes.get( ).split( SEPARATOR );
            String [ ] tabPropertiesValues;
            String userProperties;

            for ( int i = 0; i < tabUserProperties.length; i++ )
            {
                userProperties = AppPropertiesService.getProperty( CONSTANT_LUTECE_USER_PROPERTIES_PATH + "." + tabUserProperties [i] );

                if ( StringUtils.isNotBlank( userProperties ) )
                {

                    if ( userProperties.contains( SEPARATOR ) )
                    {
                        tabPropertiesValues = userProperties.split( SEPARATOR );

                        for ( int n = 0; n < tabPropertiesValues.length; n++ )
                        {
                            if ( !ATTRIBUTE_USER_MAPPING.containsKey( tabPropertiesValues [n] ) )
                            {
                                ATTRIBUTE_USER_MAPPING.put( tabPropertiesValues [n], new ArrayList<String>( ) );
                            }
                            ATTRIBUTE_USER_MAPPING.get( tabPropertiesValues [n] ).add( tabUserProperties [i] );
                        }

                    }
                    else
                    {

                        if ( !ATTRIBUTE_USER_MAPPING.containsKey( userProperties ) )
                        {
                            ATTRIBUTE_USER_MAPPING.put( userProperties, new ArrayList<String>( ) );
                        }
                        ATTRIBUTE_USER_MAPPING.get( userProperties ).add( tabUserProperties [i] );
                    }

                }
            }
        }
    }

    /**
     * Registers the authentication when the application starts. The bean is only created by its first use, the end of a sign-in: registered there, the
     * authentication would be missing until then, and the site would have no sign-in button.
     *
     * @param context
     *            the servlet context
     */
    public void initializedService( @Observes @Initialized( ApplicationScoped.class ) ServletContext context )
    {
        if ( _authService != null )
        {
            MultiLuteceAuthentication.registerAuthentication( _authService );
        }
        else
        {
            LOGGER.error( "Mylutece OAuth2 Authentication not found, please check your configuration" );
        }
    }

    /**
     * Process the authentication.
     *
     * @param request
     *            The HTTP request
     * @param mapUserInfo
     *            the map user info
     * @param token
     *            the token
     * @return the oauth 2 user
     */
    public Oauth2User processAuthentication( HttpServletRequest request, Map<String, Object> mapUserInfo, Token token )
    {
        Oauth2User user = createUser( mapUserInfo, token );

        if ( user != null )
        {
            // add Oauth2LuteceUserSessionService session
            _luteceUserSessionService.addLuteceUserSession( user.getName( ), request.getSession( true ) );
        }
        else
        {
            _logger.error( "OAuth2 sign-in refused: the userinfo has none of the user identifier attributes {}", getUserKeyDescription( ) );
        }

        SecurityService.getInstance( ).registerUser( request, user );

        return user;
    }

    /**
     * Gets the names of the user identifier attributes and of their property, for the log
     *
     * @return the names
     */
    public String getUserKeyDescription( )
    {
        return String.join( SEPARATOR, ATTRIBUTE_USER_KEY_NAME ) + " (" + PROPERTY_USER_KEY_NAME + ")";
    }

    /**
     * Creates the user described by the provider. The session is not changed.
     *
     * @param mapUserInfo
     *            the map user info
     * @param token
     *            the token
     * @return the user, or null if there is none of the user identifier attributes
     */
    public Oauth2User createUser( Map<String, Object> mapUserInfo, Token token )
    {
        // subject in user map
        if ( token.getIdToken( ) != null && token.getIdToken( ).getSubject( ) != null )
        {
            mapUserInfo.put( TOKEN_SUBJECT, token.getIdToken( ).getSubject( ) );

        }
        Oauth2User user = null;
        for ( int i = 0; i < ATTRIBUTE_USER_KEY_NAME.length; i++ )
        {

            if ( mapUserInfo.containsKey( ATTRIBUTE_USER_KEY_NAME [i] ) )
            {
                // the identifier may be sent as a number
                user = new Oauth2User( Objects.toString( mapUserInfo.get( ATTRIBUTE_USER_KEY_NAME [i] ), null ), token, _authService );
            }
        }

        if ( user != null )
        {

            for ( Entry<String, Object> entry : mapUserInfo.entrySet( ) )
            {
                if ( ATTRIBUTE_USER_MAPPING.containsKey( entry.getKey( ) ) )
                {
                    for ( String strUserInfo : ATTRIBUTE_USER_MAPPING.get( entry.getKey( ) ) )
                    {

                        Object val = entry.getValue( );
                        if ( val == null )
                        {
                            // a claim sent as null leaves the attribute empty
                            continue;
                        }
                        if ( val instanceof java.util.List )
                        {

                            StringBuffer strBufVal = new StringBuffer( );
                            @SuppressWarnings("unchecked")
                            java.util.List<Object> listValues = (java.util.List<Object>) val;
                            for ( Object tabVal : listValues )
                            {
                                if ( tabVal == null )
                                {
                                    continue;
                                }
                                strBufVal.append( tabVal.toString( ) );
                                strBufVal.append( SEPARATOR );
                            }
                            if ( strBufVal.length( ) > 0 )
                            {
                                user.setUserInfo( strUserInfo, strBufVal.substring( 0, strBufVal.length( ) - 1 ) );
                            }

                        }
                        else
                        {
                            user.setUserInfo( strUserInfo, val.toString( ) );
                        }
                    }
                }
                // set Email in lutece User
                if ( !StringUtils.isEmpty( user.getUserInfo( LuteceUser.HOME_INFO_ONLINE_EMAIL ) ) )
                {
                    user.setEmail( user.getUserInfo( LuteceUser.HOME_INFO_ONLINE_EMAIL ) );

                }
                else
                    if ( !StringUtils.isEmpty( user.getUserInfo( LuteceUser.BUSINESS_INFO_ONLINE_EMAIL ) ) )
                    {
                        user.setEmail( user.getUserInfo( LuteceUser.BUSINESS_INFO_ONLINE_EMAIL ) );

                    }

            }

            // add Identities Informations
            // get Identity key the default key is the value of lutece user name
            String strIdentityKey = user.getName( );
            String strIdentityKeyAttribute = AppPropertiesService.getProperty( PROPERTY_IDENTITY_ATTRIBUTE_KEY );
            if ( strIdentityKeyAttribute != null && mapUserInfo.containsKey( strIdentityKeyAttribute ) )
            {
                strIdentityKey = mapUserInfo.get( strIdentityKeyAttribute ).toString( );
            }

            user.setName( strIdentityKey );
            MyLuteceUserService.provideUserExternalInfos( user );
        }

        return user;
    }
    
    /**
     * 
     * @return the Lutece user Attribute provided by the authentication module
     */
    public List<LuteceUserAttributeDescription> getLuteceUserAttributesProvided(Locale locale)
    {
    	
    	List<LuteceUserAttributeDescription> listUserDescription=  new ArrayList<LuteceUserAttributeDescription>();
    
    	
    	String strUserMappingAttributes = AppPropertiesService.getProperty( PROPERTY_USER_MAPPING_ATTRIBUTES );

        if ( StringUtils.isNotBlank( strUserMappingAttributes ) )
        {
            String [ ] tabUserProperties = strUserMappingAttributes.split( SEPARATOR );
            
            for ( int i = 0; i < tabUserProperties.length; i++ )
            {
                 
                  listUserDescription.add(new LuteceUserAttributeDescription( tabUserProperties [i],  AppPropertiesService.getProperty( CONSTANT_LUTECE_USER_PROPERTIES_PATH + "." + tabUserProperties [i] ) , ""));
            }
        }
    	
         	
        return listUserDescription;
    }

    /**
     * Process the logout.
     *
     * @param request
     *            The HTTP request
     */
    public static void processLogout( HttpServletRequest request )
    {
        _logger.debug( "Process logout" );
        SecurityService.getInstance( ).logoutUser( request );
    }

    /**
     * redirect after login or logout.
     *
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     * @throws IOException
     *             if an error occurs
     */
    public  void redirect( HttpServletRequest request, HttpServletResponse response ) throws IOException
    {
        final String strLoginNextURL = PortalJspBean.getLoginNextUrl( request );
        String strNextURL = strLoginNextURL;
        _logger.debug( "OAuth2 sign-in: next URL {}", ( ) -> LogFacts.pathWithoutQuery( strLoginNextURL ) );

        if ( strNextURL != null && !SecurityUtil.isInternalRedirectUrlSafe( strNextURL, request ) )
        {
            // the refusal is written by isInternalRedirectUrlSafe
            _logger.debug( "OAuth2 sign-in: the next URL is not an internal URL, redirection to the portal" );
            strNextURL = null;
        }

        if ( StringUtils.isBlank( strNextURL ) )
        {
            // the callback is served under servlet/plugins/oauth2/: the default URL of MyLutece (../../Portal.jsp, relative
            // to jsp/site/plugins/mylutece/) would resolve to servlet/Portal.jsp, so the portal is given as an absolute URL
            strNextURL = AppPathService.getBaseUrl( request ) + AppPathService.getPortalUrl( );
        }

        strNextURL = response.encodeRedirectURL( strNextURL );

        response.sendRedirect( strNextURL );
    }
    
   
    
    
    

}

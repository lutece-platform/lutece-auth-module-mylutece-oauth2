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

import java.util.List;

import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.mylutece.authentication.MultiLuteceAuthentication;
import fr.paris.lutece.plugins.mylutece.modules.oauth2.authentication.Oauth2Authentication;
import fr.paris.lutece.portal.service.plugin.PluginService;
import fr.paris.lutece.portal.service.security.LuteceAuthentication;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockServletContext;
import jakarta.inject.Inject;
import jakarta.inject.Named;

/**
 * The authentication is registered when the application starts: before, it was only registered by the first sign-in, and the site had no sign-in button until
 * then
 */
public class Oauth2ServiceStartupTest extends LuteceTestCase
{
    @Inject
    @Named( "mylutece-oauth2.authentication" )
    private Oauth2Authentication _authentication;
    @Inject
    private Oauth2Service _service;

    @Test
    public void testStartupRegistersTheAuthentication( )
    {
        // Only the authentications of the installed plugins are listed
        PluginService.getPlugin( MyluteceOauth2Plugin.PLUGIN_NAME ).install( );
        MultiLuteceAuthentication.removeAuthentication( _authentication.getName( ) );
        assertFalse( isRegistered( ) );

        // Called by the container at startup: the observers of the plugins are not called in the unit tests
        _service.initializedService( new MockServletContext( ) );

        assertTrue( isRegistered( ) );
    }

    private boolean isRegistered( )
    {
        List<LuteceAuthentication> listAuthentications = new MultiLuteceAuthentication( ).getListLuteceAuthentication( );

        return listAuthentications.stream( ).anyMatch( authentication -> _authentication.getName( ).equals( authentication.getName( ) ) );
    }
}

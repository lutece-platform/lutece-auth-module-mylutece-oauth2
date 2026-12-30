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

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * Lets the simultaneous pages of one session use the refresh token one at a time. The lock of the core ({@link fr.paris.lutece.util.http.SessionLock}) can
 * not be held during a call to the provider: this one can. It is found with the id sent by the browser, the same for all these pages; just after
 * the sign-in, a page sent with the previous id uses another lock. It only holds in this instance, and nothing is kept once the last page has left it.
 */
final class SessionRenewalLock
{
    private static final ConcurrentHashMap<String, SessionRenewalLock> LOCKS = new ConcurrentHashMap<>( );

    private final String _strKey;
    private final ReentrantLock _lock = new ReentrantLock( );
    // changed only under the lock of its entry in the map
    private int _nPages;

    private SessionRenewalLock( String strKey )
    {
        _strKey = strKey;
    }

    /**
     * Gets the lock of the session of a request. {@link #leave( )} must be called in a finally block.
     *
     * @param request
     *            the request
     * @param session
     *            its session
     * @return the lock
     */
    static SessionRenewalLock join( HttpServletRequest request, HttpSession session )
    {
        String strRequestedId = request.getRequestedSessionId( );

        return LOCKS.compute( strRequestedId != null ? strRequestedId : session.getId( ), ( strKey, current ) -> {
            SessionRenewalLock lock = current != null ? current : new SessionRenewalLock( strKey );
            lock._nPages++;
            return lock;
        } );
    }

    /**
     * Waits for the lock
     *
     * @param lSeconds
     *            the longest wait
     * @return true if this page has the lock
     */
    boolean tryLock( long lSeconds )
    {
        try
        {
            return _lock.tryLock( lSeconds, TimeUnit.SECONDS );
        }
        catch( InterruptedException e )
        {
            Thread.currentThread( ).interrupt( );
            return false;
        }
    }

    /**
     * Releases the lock if this page has it, and forgets it if no other page waits for it
     */
    void leave( )
    {
        if ( _lock.isHeldByCurrentThread( ) )
        {
            _lock.unlock( );
        }

        LOCKS.computeIfPresent( _strKey, ( strKey, lock ) -> --lock._nPages == 0 ? null : lock );
    }

    /**
     * Gets the number of sessions with a page that has or waits for the lock
     *
     * @return the number of locks
     */
    static int count( )
    {
        return LOCKS.size( );
    }
}

/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.activemq.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.util.HashSet;
import java.util.Set;

import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

import org.apache.activemq.command.ActiveMQDestination;
import org.apache.activemq.command.ActiveMQQueue;
import org.apache.activemq.command.ActiveMQTopic;
import org.apache.activemq.jaas.GroupPrincipal;
import org.junit.Test;

/**
 * A destination name containing LDAP DN / filter metacharacters must be escaped before it is
 * placed into the queue/topic search base, so it cannot add RDNs or otherwise change the
 * subtree used for the ACL lookup.
 */
public class LDAPAuthorizationMapEscapingTest {

    private static final String[] CRAFTED_NAMES = {
        "evil,ou=admins",
        "a+uid=admin",
        "x=y",
        "back\\slash",
        "lt<gt>",
        "semi;colon",
        "quo\"te",
        "star*(paren)",
        "all*()\\,=+<>;\"",
        "#leading",
        " padded ",
    };

    private static final int TEMPLATE_RDNS = 6;

    @Test
    public void testQueueNameEscapedInSearchBase() throws Exception {
        for (String name : CRAFTED_NAMES) {
            assertSearchBase(rawQueue(name), name, "ou=queues,ou=destinations,o=ActiveMQ,dc=example,dc=com");
        }
    }

    @Test
    public void testTopicNameEscapedInSearchBase() throws Exception {
        for (String name : CRAFTED_NAMES) {
            assertSearchBase(rawTopic(name), name, "ou=topics,ou=destinations,o=ActiveMQ,dc=example,dc=com");
        }
    }

    @Test
    public void testPlainNameUnchanged() throws Exception {
        CapturingMap map = new CapturingMap();
        map.getACLs(new ActiveMQQueue("TEST.FOO"), "(cn=read)", "uniqueMember");
        assertEquals("uid=TEST.FOO,ou=queues,ou=destinations,o=ActiveMQ,dc=example,dc=com", map.capturedBase);
    }

    // A physical name as it arrives unmarshalled off the wire: no trimming or composite parsing.
    private static ActiveMQDestination rawQueue(final String name) {
        return new ActiveMQQueue() {
            @Override
            public String getPhysicalName() {
                return name;
            }
        };
    }

    private static ActiveMQDestination rawTopic(final String name) {
        return new ActiveMQTopic() {
            @Override
            public String getPhysicalName() {
                return name;
            }
        };
    }

    private void assertSearchBase(ActiveMQDestination destination, String physicalName, String suffix) throws Exception {
        CapturingMap map = new CapturingMap();
        map.getACLs(destination, "(cn=read)", "uniqueMember");

        assertNotNull(map.capturedBase);
        assertEquals("uid=" + Rdn.escapeValue(physicalName) + "," + suffix, map.capturedBase);

        LdapName parsed = new LdapName(map.capturedBase);
        assertEquals("crafted name [" + physicalName + "] changed the search base structure",
                TEMPLATE_RDNS, parsed.size());
        assertEquals(new LdapName(suffix), parsed.getPrefix(TEMPLATE_RDNS - 1));
        Rdn leaf = parsed.getRdn(TEMPLATE_RDNS - 1);
        assertEquals("uid", leaf.getType());
        assertEquals(physicalName, leaf.getValue());
    }

    private static class CapturingMap extends LDAPAuthorizationMap {
        String capturedBase;

        @Override
        protected DirContext open() throws NamingException {
            return null;
        }

        @Override
        protected Set<GroupPrincipal> getACLs(String destinationBase, SearchControls constraints, String roleBase, String roleAttribute) {
            capturedBase = destinationBase;
            return new HashSet<GroupPrincipal>();
        }
    }
}

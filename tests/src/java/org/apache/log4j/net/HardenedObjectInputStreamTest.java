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
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    /** maximum time to wait for a payload to be read. */
    private static final long TIMEOUT = 10000;

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    private static byte[] serialize(final Object[] objects) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < objects.length; i++) {
            oos.writeObject(objects[i]);
        }
        oos.close();
        return bos.toByteArray();
    }

    /**
     * Builds a CVE-2023-26464 payload that stays below
     * {@link HardenedObjectInputStream#MAX_COLLECTION_COUNT}: a HashSet
     * holding a chain of 20 lists where each list references the next one
     * 100 times. Back-references are cheap to send, yet hashing the chain,
     * as HashSet.readObject() does, visits 100^20 elements. The set is
     * filled before the lists so that building the payload never computes
     * the expensive hash code itself.
     */
    public static Set createNestedListsPayload() {
        Set root = new HashSet();
        List current = new ArrayList();
        root.add(current);
        for (int depth = 0; depth < 20; depth++) {
            List next = new ArrayList();
            for (int i = 0; i < 100; i++) {
                current.add(next);
            }
            current = next;
        }
        current.add("foo");
        return root;
    }

    /**
     * Reads one object in another thread, so that a payload which is not
     * rejected fails the test instead of hanging the build.
     *
     * @return the object read, or the exception thrown while reading it.
     */
    private static Object readWithTimeout(final HardenedObjectInputStream hois)
            throws InterruptedException {
        final Object[] result = new Object[1];
        Thread reader = new Thread(new Runnable() {
            public void run() {
                Object read;
                try {
                    read = hois.readObject();
                } catch (Throwable t) {
                    read = t;
                }
                synchronized (result) {
                    result[0] = read;
                }
            }
        });
        reader.setDaemon(true);
        reader.start();
        reader.join(TIMEOUT);
        assertFalse("Deserialization did not complete within " + TIMEOUT
                + " ms, the nested collections were not rejected", reader.isAlive());
        synchronized (result) {
            return result[0];
        }
    }

    private static void assertRejected(final Object result) {
        if (!(result instanceof InvalidObjectException)) {
            // never print the payload itself: its toString() is exponential too
            fail("Nested collections should have been rejected, got "
                    + (result instanceof Throwable ? result : (result == null ? null : result.getClass())));
        }
        String msg = ((InvalidObjectException) result).getMessage();
        assertTrue(msg, msg.indexOf("CVE-2023-26464") != -1);
    }

    private static LoggingEvent createEvent(final String message) {
        Logger logger = Logger.getLogger(HardenedObjectInputStreamTest.class);
        LoggingEvent event = new LoggingEvent(
                HardenedObjectInputStreamTest.class.getName(), logger, Level.WARN, message, null);
        // populate the lazily computed fields, as SocketAppender does before sending
        event.getNDC();
        event.getThreadName();
        event.getMDCCopy();
        event.getRenderedMessage();
        event.getThrowableStrRep();
        event.getLocationInformation();
        return event;
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            Object result = readWithTimeout(hois);
            if (result instanceof InvalidObjectException) {
                // Our resolveObject-based collection count limit caught it (pre-JDK 9)
                assertTrue("Should mention collection limit",
                        ((InvalidObjectException) result).getMessage().indexOf("collection") != -1);
            } else if (!(result instanceof java.io.InvalidClassException)) {
                // On JDK 9+, the built-in ObjectInputFilter may reject it first
                // with "filter status: REJECTED". Either way, the attack is blocked.
                fail("Deeply nested HashSet should be rejected due to collection count limit");
            }
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * Lists referencing the next list many times stay below the collection
     * count limit, but hashing them is exponential all the same.
     */
    public void testRepeatedReferencesToNestedListsRejected() throws Exception {
        byte[] serialized = serialize(createNestedListsPayload());

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]);
        try {
            assertRejected(readWithTimeout(hois));
        } finally {
            hois.close();
        }
    }

    /**
     * Map entries (java.util.AbstractMap$SimpleEntry) are not collections,
     * yet their hashCode() combines the hash codes of their key and value: a
     * chain of entries whose key and value both reference the next entry,
     * hashed by a single HashSet, is exponential as well.
     */
    public void testNestedMapEntriesRejected() throws Exception {
        Map.Entry chain = new AbstractMap.SimpleEntry("foo", "bar");
        for (int i = 0; i < 40; i++) {
            chain = new AbstractMap.SimpleEntry(chain, chain);
        }
        Map.Entry top = new AbstractMap.SimpleEntry("top", null);
        Set root = new HashSet();
        // add the entry while its hash code is still cheap to compute
        root.add(top);
        top.setValue(chain);
        byte[] serialized = serialize(root);

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]);
        try {
            assertRejected(readWithTimeout(hois));
        } finally {
            hois.close();
        }
    }

    /**
     * A collection with many elements is not nested and must still be
     * accepted.
     */
    public void testLargeFlatCollectionAllowed() throws Exception {
        Hashtable mdc = new Hashtable();
        List values = new ArrayList();
        for (int i = 0; i < 10000; i++) {
            values.add("value" + i);
        }
        mdc.put("values", values);
        mdc.put("user", "alice");

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialize(mdc)), new String[0]);
        try {
            assertEquals(mdc, hois.readObject());
        } finally {
            hois.close();
        }
    }

    /**
     * Each object read with readAdaptedObject() gets its own collection
     * budget, so that long-lived connections keep working.
     */
    public void testEachTopLevelObjectHasItsOwnBudget() throws Exception {
        Object[] objects = new Object[3 * HardenedObjectInputStream.MAX_COLLECTION_COUNT];
        for (int i = 0; i < objects.length; i++) {
            Hashtable mdc = new Hashtable();
            Vector values = new Vector();
            values.addElement("value" + i);
            mdc.put("values", values);
            objects[i] = mdc;
        }

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialize(objects)), new String[0]);
        try {
            for (int i = 0; i < objects.length; i++) {
                assertEquals(objects[i], hois.readAdaptedObject());
            }
        } finally {
            hois.close();
        }
    }

    /**
     * Sends a legitimate event followed by an event carrying nested
     * collections in its MDC to a SocketNode over a real socket: the
     * legitimate event must be logged while the malicious one must be
     * rejected instead of keeping the SocketNode busy hashing it.
     */
    public void testSocketNodeRejectsNestedCollectionsInMdc() throws Exception {
        Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.DEBUG));
        VectorAppender appender = new VectorAppender();
        hierarchy.getRootLogger().addAppender(appender);

        LoggingEvent legitimate = createEvent("legitimate");
        LoggingEvent malicious;
        MDC.put("payload", createNestedListsPayload());
        try {
            malicious = createEvent("malicious");
        } finally {
            MDC.remove("payload");
        }
        byte[] bytes = serialize(new Object[] { legitimate, malicious, legitimate });

        ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        try {
            Socket client = new Socket(serverSocket.getInetAddress(), serverSocket.getLocalPort());
            Socket server = serverSocket.accept();
            OutputStream out = client.getOutputStream();
            out.write(bytes);
            out.flush();
            client.close();

            Thread node = new Thread(new SocketNode(server, hierarchy));
            node.setDaemon(true);
            node.start();
            node.join(TIMEOUT);
            assertFalse("SocketNode did not reject the nested collections within "
                    + TIMEOUT + " ms", node.isAlive());
        } finally {
            serverSocket.close();
        }

        assertEquals(1, appender.getVector().size());
        LoggingEvent received = (LoggingEvent) appender.getVector().elementAt(0);
        assertEquals("legitimate", received.getRenderedMessage());
    }
}

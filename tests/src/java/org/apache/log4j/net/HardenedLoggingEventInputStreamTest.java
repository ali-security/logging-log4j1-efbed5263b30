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
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.Serializable;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.HashMap;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests that logging events received by {@link SocketNode} are read with a
 * {@link HardenedLoggingEventInputStream}, so that classes other than those
 * making up a {@link LoggingEvent} are never deserialized (CVE-2019-17571).
 */
public class HardenedLoggingEventInputStreamTest extends TestCase {

  public HardenedLoggingEventInputStreamTest(final String name) {
    super(name);
  }

  protected void setUp() {
    TrackingPayload.deserialized = false;
  }

  protected void tearDown() {
    MDC.remove("key");
    MDC.remove("payload");
    TrackingPayload.deserialized = false;
  }

  /**
   * A serializable class that records whether its readObject method ran.
   */
  public static class TrackingPayload implements Serializable {
    private static final long serialVersionUID = 1L;

    static volatile boolean deserialized = false;

    private void readObject(ObjectInputStream in)
        throws IOException, ClassNotFoundException {
      in.defaultReadObject();
      deserialized = true;
    }
  }

  private static byte[] serialize(final Object[] objects) throws IOException {
    ByteArrayOutputStream baos = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(baos);
    for (int i = 0; i < objects.length; i++) {
      oos.writeObject(objects[i]);
    }
    oos.close();
    return baos.toByteArray();
  }

  private static LoggingEvent createEvent(final Object message, final Throwable t) {
    Logger logger = Logger.getLogger(HardenedLoggingEventInputStreamTest.class);
    LoggingEvent event = new LoggingEvent(
        HardenedLoggingEventInputStreamTest.class.getName(), logger, Level.WARN, message, t);
    // populate the lazily computed fields, as SocketAppender does before sending
    event.getNDC();
    event.getThreadName();
    event.getMDCCopy();
    event.getRenderedMessage();
    event.getThrowableStrRep();
    event.getLocationInformation();
    return event;
  }

  private static void assertRejected(final String className,
                                     final InvalidClassException e) {
    String msg = e.getMessage();
    assertTrue(msg, msg.indexOf("Unauthorized deserialization attempt") != -1);
    assertTrue(msg, msg.indexOf(className) != -1);
  }

  private static Object readSingleObject(final byte[] bytes) throws Exception {
    HardenedLoggingEventInputStream ois =
        new HardenedLoggingEventInputStream(new ByteArrayInputStream(bytes));
    try {
      return ois.readObject();
    } finally {
      ois.close();
    }
  }

  public void testLoggingEventIsDeserialized() throws Exception {
    MDC.put("key", "value");
    LoggingEvent event = createEvent("hello", new Exception("testing"));

    LoggingEvent copy = (LoggingEvent) readSingleObject(serialize(new Object[] { event }));

    assertEquals(event.getLoggerName(), copy.getLoggerName());
    assertEquals(Level.WARN, copy.getLevel());
    assertEquals("hello", copy.getRenderedMessage());
    assertEquals("value", copy.getMDC("key"));
    assertEquals(event.timeStamp, copy.timeStamp);
    assertNotNull(copy.getThrowableStrRep());
    assertEquals(event.getThrowableStrRep()[0], copy.getThrowableStrRep()[0]);
    assertNotNull(copy.getLocationInformation());
    assertEquals(event.getLocationInformation().fullInfo,
        copy.getLocationInformation().fullInfo);
  }

  public void testBadPayloadIsRejected() throws Exception {
    byte[] bytes = serialize(new Object[] { new BadPayload("x") });
    try {
      readSingleObject(bytes);
      fail("BadPayload should not have been deserialized");
    } catch (InvalidClassException expected) {
      assertRejected(BadPayload.class.getName(), expected);
    }
  }

  public void testUnauthorizedArrayIsRejected() throws Exception {
    byte[] bytes = serialize(new Object[] { new BadPayload[] { new BadPayload("x") } });
    try {
      readSingleObject(bytes);
      fail("BadPayload[] should not have been deserialized");
    } catch (InvalidClassException expected) {
      assertRejected(BadPayload[].class.getName(), expected);
    }
  }

  public void testUnauthorizedClassInsideMdcIsRejected() throws Exception {
    MDC.put("payload", new TrackingPayload());
    LoggingEvent event = createEvent("hello", null);
    MDC.remove("payload");

    byte[] bytes = serialize(new Object[] { event });
    try {
      readSingleObject(bytes);
      fail("TrackingPayload carried in the MDC should not have been deserialized");
    } catch (InvalidClassException expected) {
      assertRejected(TrackingPayload.class.getName(), expected);
    }
    assertFalse(TrackingPayload.deserialized);
  }

  /**
   * A JDK gadget (java.util.HashMap keyed by java.net.URL, the "URLDNS"
   * chain) must be stopped at the first class outside of the whitelist.
   */
  public void testJdkGadgetIsRejected() throws Exception {
    HashMap gadget = new HashMap();
    gadget.put(new URL("file:/log4j-gadget"), "x");

    byte[] bytes = serialize(new Object[] { gadget });
    try {
      readSingleObject(bytes);
      fail("java.net.URL should not have been deserialized");
    } catch (InvalidClassException expected) {
      assertRejected(URL.class.getName(), expected);
    }
  }

  /**
   * Sends a legitimate event followed by an unauthorized object to a
   * SocketNode over a real socket: the event must be logged while the
   * unauthorized object must never be deserialized.
   */
  public void testSocketNodeDoesNotDeserializeUnauthorizedClasses() throws Exception {
    Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.DEBUG));
    VectorAppender appender = new VectorAppender();
    hierarchy.getRootLogger().addAppender(appender);

    LoggingEvent event = createEvent("legitimate", null);
    byte[] bytes = serialize(new Object[] { event, new TrackingPayload(), event });

    ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
    try {
      Socket client = new Socket(serverSocket.getInetAddress(), serverSocket.getLocalPort());
      Socket server = serverSocket.accept();
      OutputStream out = client.getOutputStream();
      out.write(bytes);
      out.flush();
      client.close();

      SocketNode node = new SocketNode(server, hierarchy);
      node.run();
    } finally {
      serverSocket.close();
    }

    assertFalse("TrackingPayload was deserialized by SocketNode", TrackingPayload.deserialized);
    assertEquals(1, appender.getVector().size());
    LoggingEvent received = (LoggingEvent) appender.getVector().elementAt(0);
    assertEquals("legitimate", received.getRenderedMessage());
  }
}

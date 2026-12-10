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
package org.apache.log4j.chainsaw;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.net.HardenedObjectInputStreamTest;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.ThrowableInformation;

/**
 * Tests that logging events received by the Chainsaw {@link LoggingReceiver}
 * are read with a HardenedLoggingEventInputStream, so that classes other than
 * those making up a {@link LoggingEvent} are never deserialized
 * (CVE-2022-23307).
 */
public class LoggingReceiverTest extends TestCase {

  /** maximum time to wait for the receiver to close a connection. */
  private static final long TIMEOUT = 10000;

  private RecordingTableModel model;
  private LoggingReceiver receiver;
  private ServerSocket receiverSocket;
  private Logger receiverLogger;
  private VectorAppender receiverLog;

  public LoggingReceiverTest(final String name) {
    super(name);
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

  /**
   * A table model that remembers every event handed to it by the receiver.
   */
  private static class RecordingTableModel extends MyTableModel {
    private final List received = new ArrayList();

    public void addEvent(EventDetails aEvent) {
      synchronized (received) {
        received.add(aEvent);
      }
      super.addEvent(aEvent);
    }

    List getReceived() {
      synchronized (received) {
        return new ArrayList(received);
      }
    }
  }

  protected void setUp() throws Exception {
    TrackingPayload.deserialized = false;

    receiverLog = new VectorAppender();
    receiverLogger = Logger.getLogger(LoggingReceiver.class);
    receiverLogger.setLevel(Level.DEBUG);
    receiverLogger.addAppender(receiverLog);

    model = new RecordingTableModel();
    receiver = new LoggingReceiver(model, 0);
    Field field = LoggingReceiver.class.getDeclaredField("mSvrSock");
    field.setAccessible(true);
    receiverSocket = (ServerSocket) field.get(receiver);
    receiver.start();
  }

  protected void tearDown() throws Exception {
    receiverSocket.close();
    receiverLogger.removeAppender(receiverLog);
    receiverLogger.setLevel(null);
    MDC.remove("payload");
    TrackingPayload.deserialized = false;
  }

  private static LoggingEvent createEvent(final String message) {
    Logger logger = Logger.getLogger(LoggingReceiverTest.class);
    LoggingEvent event = new LoggingEvent(
        LoggingReceiverTest.class.getName(), logger, Level.WARN, message, null);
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
   * Writes the given objects to the receiver over a real socket, the way
   * a SocketAppender would.
   */
  private void send(final Object[] objects) throws IOException {
    ByteArrayOutputStream baos = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(baos);
    for (int i = 0; i < objects.length; i++) {
      oos.writeObject(objects[i]);
    }
    oos.close();

    Socket client = new Socket(InetAddress.getByName("127.0.0.1"),
        receiverSocket.getLocalPort());
    try {
      OutputStream out = client.getOutputStream();
      out.write(baos.toByteArray());
      out.flush();
    } finally {
      client.close();
    }
  }

  /**
   * Waits until the receiver reports that it closed the client connection.
   *
   * @return the logging event reporting the closed connection, or null if
   *         the connection was not closed in time.
   */
  private LoggingEvent waitForConnectionClosed() throws InterruptedException {
    long end = System.currentTimeMillis() + TIMEOUT;
    while (System.currentTimeMillis() < end) {
      Vector logged = receiverLog.getVector();
      for (int i = 0; i < logged.size(); i++) {
        LoggingEvent e = (LoggingEvent) logged.elementAt(i);
        String msg = e.getRenderedMessage();
        if (msg != null && msg.indexOf("closing connection") != -1) {
          return e;
        }
      }
      Thread.sleep(50);
    }
    return null;
  }

  private static void assertRejected(final LoggingEvent closed,
                                     final String className) {
    assertNotNull("The receiver did not close the connection", closed);
    assertEquals("Got IOException, closing connection",
        closed.getRenderedMessage());
    ThrowableInformation ti = closed.getThrowableInformation();
    assertNotNull(ti);
    Throwable t = ti.getThrowable();
    assertTrue(String.valueOf(t), t instanceof InvalidClassException);
    String msg = t.getMessage();
    assertTrue(msg, msg.indexOf("Unauthorized deserialization attempt") != -1);
    assertTrue(msg, msg.indexOf(className) != -1);
  }

  public void testLoggingEventsAreReceived() throws Exception {
    send(new Object[] { createEvent("first"), createEvent("second") });

    LoggingEvent closed = waitForConnectionClosed();
    assertNotNull("The receiver did not close the connection", closed);
    assertEquals("Reached EOF, closing connection", closed.getRenderedMessage());

    List received = model.getReceived();
    assertEquals(2, received.size());
    assertEquals("first", ((EventDetails) received.get(0)).getMessage());
    assertEquals("second", ((EventDetails) received.get(1)).getMessage());
  }

  /**
   * Sends a legitimate event followed by an unauthorized object: the event
   * must reach the model while the unauthorized object must never be
   * deserialized.
   */
  public void testUnauthorizedClassIsNotDeserialized() throws Exception {
    send(new Object[] {
        createEvent("legitimate"), new TrackingPayload(), createEvent("after") });

    LoggingEvent closed = waitForConnectionClosed();
    assertFalse("TrackingPayload was deserialized by LoggingReceiver",
        TrackingPayload.deserialized);
    assertRejected(closed, TrackingPayload.class.getName());

    List received = model.getReceived();
    assertEquals(1, received.size());
    assertEquals("legitimate", ((EventDetails) received.get(0)).getMessage());
  }

  public void testUnauthorizedClassInsideMdcIsNotDeserialized() throws Exception {
    MDC.put("payload", new TrackingPayload());
    LoggingEvent event = createEvent("hello");
    MDC.remove("payload");

    send(new Object[] { event });

    LoggingEvent closed = waitForConnectionClosed();
    assertFalse("TrackingPayload carried in the MDC was deserialized by LoggingReceiver",
        TrackingPayload.deserialized);
    assertRejected(closed, TrackingPayload.class.getName());
    assertEquals(0, model.getReceived().size());
  }

  /**
   * A JDK gadget (java.util.HashMap keyed by java.net.URL, the "URLDNS"
   * chain) must be stopped at the first class outside of the whitelist.
   */
  public void testJdkGadgetIsNotDeserialized() throws Exception {
    HashMap gadget = new HashMap();
    gadget.put(new URL("file:/log4j-gadget"), "x");

    send(new Object[] { gadget });

    LoggingEvent closed = waitForConnectionClosed();
    assertRejected(closed, URL.class.getName());
    assertEquals(0, model.getReceived().size());
  }

  /**
   * An event carrying nested collections whose hashCode() is exponential in
   * its MDC must be rejected instead of keeping the receiver busy hashing
   * them (CVE-2023-26464), while the event sent before it still reaches the
   * model.
   */
  public void testNestedCollectionsInMdcAreRejected() throws Exception {
    MDC.put("payload", HardenedObjectInputStreamTest.createNestedListsPayload());
    LoggingEvent malicious = createEvent("malicious");
    MDC.remove("payload");

    send(new Object[] { createEvent("legitimate"), malicious });

    LoggingEvent closed = waitForConnectionClosed();
    assertNotNull("The receiver did not reject the nested collections", closed);
    assertEquals("Got IOException, closing connection",
        closed.getRenderedMessage());
    ThrowableInformation ti = closed.getThrowableInformation();
    assertNotNull(ti);
    Throwable t = ti.getThrowable();
    assertTrue(String.valueOf(t), t instanceof InvalidObjectException);
    String msg = t.getMessage();
    assertTrue(msg, msg.indexOf("CVE-2023-26464") != -1);

    List received = model.getReceived();
    assertEquals(1, received.size());
    assertEquals("legitimate", ((EventDetails) received.get(0)).getMessage());
  }
}

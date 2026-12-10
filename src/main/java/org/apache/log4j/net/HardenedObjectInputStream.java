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

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayList;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * HardenedObjectInputStream restricts the set of classes that can be
 * deserialized to a set of explicitly whitelisted classes. This prevents
 * certain type of attacks from being successful.
 * 
 * <p>
 * It is assumed that classes in the "java.lang" and "java.util" packages are
 * always authorized.
 * </p>
 *
 *        === Copied from the logback project with permission ==
 */
public class HardenedObjectInputStream extends ObjectInputStream {

	static final String ARRAY_CLASS_PREFIX = "[L";
	final List whitelistedClassNames;
	final static String[] JAVA_PACKAGES = new String[] { "java.lang", "java.util", ARRAY_CLASS_PREFIX + "java.lang" };

	/**
	 * Maximum number of Map/Collection instances allowed during deserialization
	 * of a single object graph. This mitigates CVE-2023-26464 where deeply
	 * nested hash-based collections cause exponential hashCode() computation.
	 *
	 * With N collection objects, the worst-case hashCode cost is O(2^(N/2)).
	 * A limit of 32 bounds this to O(2^16) = ~65K operations.
	 * A normal LoggingEvent has 1-2 collections (MDC Hashtable, properties).
	 */
	static final int MAX_COLLECTION_COUNT = 32;

	/**
	 * Maximum size of any Map/Collection/Map.Entry deserialized in a single
	 * object graph, counting the elements of nested collections once for every
	 * reference to them. Back-references to the same collection are cheap to
	 * send and are not counted by {@link #MAX_COLLECTION_COUNT}, yet hashCode()
	 * visits them all, so a few lists referencing each other many times would
	 * still cause exponential hashCode() computation (CVE-2023-26464).
	 */
	static final int MAX_COLLECTION_WEIGHT = 1 << 16;

	private int collectionCount = 0;

	/**
	 * Sizes of the collections already read in the current object graph, keyed
	 * by identity so that computing them never calls hashCode().
	 */
	private final Map collectionWeights = new IdentityHashMap();

	public HardenedObjectInputStream(InputStream in, String[] whilelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		if (whilelist != null) {
			for (int i = 0; i < whilelist.length; i++) {
				this.whitelistedClassNames.add(whilelist[i]);
			}
		}
	}

	public HardenedObjectInputStream(InputStream in, List whitelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		this.whitelistedClassNames.addAll(whitelist);
	}

	protected Class resolveClass(ObjectStreamClass anObjectStreamClass) throws IOException, ClassNotFoundException {

		String incomingClassName = anObjectStreamClass.getName();

		if (!isWhitelisted(incomingClassName)) {
			throw new InvalidClassException("Unauthorized deserialization attempt", incomingClassName);
		}

		return super.resolveClass(anObjectStreamClass);
	}

	private boolean isWhitelisted(String incomingClassName) {
		for (int i = 0; i < JAVA_PACKAGES.length; i++) {
			if (incomingClassName.startsWith(JAVA_PACKAGES[i]))
				return true;
		}
		for (int i = 0; i < whitelistedClassNames.size(); i++) {
			String whiteListed = (String) whitelistedClassNames.get(i);
			if (incomingClassName.equals(whiteListed))
				return true;
		}
		return false;
	}

	/**
	 * Reads an object from the stream, resetting the collection counter
	 * so that each top-level readObject call gets its own budget.
	 * Callers should use this instead of {@link #readObject()} directly
	 * when reading multiple objects from the same stream.
	 */
	public Object readAdaptedObject() throws IOException, ClassNotFoundException {
		collectionCount = 0;
		collectionWeights.clear();
		return readObject();
	}

	/**
	 * Counts Map and Collection instances during deserialization to prevent
	 * CVE-2023-26464: deeply nested hash-based collections cause exponential
	 * hashCode() computation during deserialization.
	 */
	protected Object resolveObject(Object obj) throws IOException {
		if (obj instanceof Map || obj instanceof Collection) {
			collectionCount++;
			if (collectionCount > MAX_COLLECTION_COUNT) {
				throw new InvalidObjectException(
					"Exceeded maximum number of collection objects during deserialization: "
					+ MAX_COLLECTION_COUNT
					+ ". Possible CVE-2023-26464 attack via nested collections.");
			}
		}
		if (obj instanceof Map || obj instanceof Collection || obj instanceof Map.Entry) {
			long weight = computeWeight(obj);
			if (weight > MAX_COLLECTION_WEIGHT) {
				throw new InvalidObjectException(
					"Exceeded maximum size of nested collection objects during deserialization: "
					+ MAX_COLLECTION_WEIGHT
					+ ". Possible CVE-2023-26464 attack via nested collections.");
			}
			collectionWeights.put(obj, new Long(weight));
		}
		return super.resolveObject(obj);
	}

	/**
	 * Computes the number of elements hashCode() visits for the given
	 * Map/Collection/Map.Entry, whose elements have all been resolved already.
	 */
	private long computeWeight(Object obj) {
		long weight = 1;
		if (obj instanceof Map) {
			Iterator entries = ((Map) obj).entrySet().iterator();
			while (entries.hasNext() && weight <= MAX_COLLECTION_WEIGHT) {
				Map.Entry entry = (Map.Entry) entries.next();
				weight += weightOf(entry.getKey()) + weightOf(entry.getValue());
			}
		} else if (obj instanceof Collection) {
			Iterator elements = ((Collection) obj).iterator();
			while (elements.hasNext() && weight <= MAX_COLLECTION_WEIGHT) {
				weight += weightOf(elements.next());
			}
		} else {
			Map.Entry entry = (Map.Entry) obj;
			weight += weightOf(entry.getKey()) + weightOf(entry.getValue());
		}
		return weight;
	}

	private long weightOf(Object element) {
		Long weight = (Long) collectionWeights.get(element);
		return weight == null ? 1 : weight.longValue();
	}

	protected void addToWhitelist(List additionalAuthorizedClasses) {
		whitelistedClassNames.addAll(additionalAuthorizedClasses);
	}
}
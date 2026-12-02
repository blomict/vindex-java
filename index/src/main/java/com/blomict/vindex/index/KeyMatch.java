package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;

/**
 * A key found by a lookup, and the root of its value log: the Merkle tree of the input log entry
 * indices at which the key appears.
 *
 * @param key the canonical key
 * @param valueRoot the value log root, which {@link IndexVerifier#verifyValues} checks pages
 *     against
 */
public record KeyMatch(String key, Hash valueRoot) {}

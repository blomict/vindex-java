package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.io.ByteArrayOutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import org.jspecify.annotations.Nullable;

/**
 * The prefix tree of a verifiable index (c2sp.org/tlog-vindex): the path-compressed binary Merkle
 * Patricia Trie that maps every key with occurrences to its value log root. Its root hash is the
 * {@code mpt-root} of an index state.
 *
 * <p>An instance is an immutable snapshot that proves key and prefix lookups, as an index server
 * answers them. Every node caches its hash, so a proof takes time proportional to its length.
 */
public final class PrefixTree {

  /** The root hash of the empty tree, SHA-256 of the empty string. */
  public static final Hash EMPTY_ROOT = Mpt.EMPTY;

  private static final PrefixTree EMPTY = new PrefixTree(null);

  private final @Nullable Node root;

  private PrefixTree(@Nullable Node root) {
    this.root = root;
  }

  /**
   * Builds the tree over the given keys, in one pass without recursion.
   *
   * @param valueRoots each key's value log root, iterated in increasing key order; for canonical
   *     keys, natural {@link String} order is byte order
   * @return the tree
   * @throws IllegalArgumentException if a key is not canonical or the keys are not iterated in
   *     strictly increasing order
   */
  public static PrefixTree of(SortedMap<String, Hash> valueRoots) {
    if (valueRoots.isEmpty()) {
      return EMPTY;
    }
    record Pending(Node left, int bit) {}
    Deque<Pending> stack = new ArrayDeque<>();
    Iterator<Map.Entry<String, Hash>> entries = valueRoots.entrySet().iterator();
    Leaf first = leaf(entries.next());
    Node current = first;
    byte[] previous = first.bytes;
    while (entries.hasNext()) {
      Leaf leaf = leaf(entries.next());
      if (Arrays.compareUnsigned(previous, leaf.bytes) >= 0) {
        throw new IllegalArgumentException("keys are not in increasing byte order");
      }
      // The tree is the Cartesian tree of the split bits between adjacent keys.
      int b = Mpt.splitBit(previous, leaf.bytes);
      while (!stack.isEmpty() && stack.peek().bit() > b) {
        Pending pending = stack.pop();
        current = new Inner(pending.bit(), pending.left(), current);
      }
      stack.push(new Pending(current, b));
      current = leaf;
      previous = leaf.bytes;
    }
    while (!stack.isEmpty()) {
      Pending pending = stack.pop();
      current = new Inner(pending.bit(), pending.left(), current);
    }
    return new PrefixTree(current);
  }

  private static Leaf leaf(Map.Entry<String, Hash> entry) {
    return new Leaf(entry.getKey(), canonical(entry.getKey()), entry.getValue());
  }

  /**
   * Computes the root hash of the tree over the given keys.
   *
   * @param valueRoots each key's value log root, iterated in increasing key order
   * @return the root hash, {@link #EMPTY_ROOT} for no keys
   * @throws IllegalArgumentException if a key is not canonical or the keys are not iterated in
   *     strictly increasing order
   */
  public static Hash rootHash(SortedMap<String, Hash> valueRoots) {
    return of(valueRoots).rootHash();
  }

  /**
   * Returns the root hash.
   *
   * @return the root hash, {@link #EMPTY_ROOT} for an empty tree
   */
  public Hash rootHash() {
    return root == null ? EMPTY_ROOT : root.hash();
  }

  /**
   * Returns the number of keys.
   *
   * @return the number of keys
   */
  public long size() {
    return root == null ? 0 : root.count();
  }

  /**
   * Proves whether a key is in the tree.
   *
   * @param key a canonical key
   * @return the key's match, if it is present, and the proof
   * @throws IllegalArgumentException if {@code key} is not canonical
   */
  public KeysProof proveKey(String key) {
    byte[] target = canonical(key);
    if (root == null) {
      return new KeysProof(List.of(), new byte[0]);
    }
    List<Step> steps = new ArrayList<>();
    Leaf leaf = descendToLeaf(root, target, steps);
    if (Arrays.equals(leaf.bytes, target)) {
      return new KeysProof(List.of(leaf.match()), encode(null, steps));
    }
    return new KeysProof(List.of(), encode(leaf, steps));
  }

  /**
   * Counts the keys that start with a prefix, without proving anything: for refusing a lookup with
   * too many matches before building its response.
   *
   * @param prefix a canonical key
   * @return the number of keys with the prefix
   * @throws IllegalArgumentException if {@code prefix} is not canonical
   */
  public long countPrefix(String prefix) {
    byte[] target = canonical(prefix);
    Node subtree = root == null ? null : prefixSubtree(root, target, new ArrayList<>());
    return subtree != null && startsWith(leftmost(subtree).bytes, target) ? subtree.count() : 0;
  }

  /**
   * Proves which keys start with a prefix.
   *
   * @param prefix a canonical key
   * @return every key with the prefix, in increasing order, and the proof that none is missing
   * @throws IllegalArgumentException if {@code prefix} is not canonical
   */
  public KeysProof provePrefix(String prefix) {
    byte[] target = canonical(prefix);
    if (root == null) {
      return new KeysProof(List.of(), new byte[0]);
    }
    List<Step> steps = new ArrayList<>();
    Node subtree = prefixSubtree(root, target, steps);
    // Below the prefix's bits, a subtree's keys all share the prefix or none of them do.
    if (startsWith(leftmost(subtree).bytes, target)) {
      return new KeysProof(leaves(subtree), encode(null, steps));
    }
    Leaf leaf = descendToLeaf(subtree, target, steps);
    return new KeysProof(List.of(), encode(leaf, steps));
  }

  /** Walks down from {@code node} while split bits are inside the prefix, recording the steps. */
  private static Node prefixSubtree(Node node, byte[] prefix, List<Step> steps) {
    Node current = node;
    while (current instanceof Inner inner && inner.bit < 8 * prefix.length) {
      current = inner.follow(prefix, steps);
    }
    return current;
  }

  /** Walks down from {@code node} along the bits of the padded target to a leaf. */
  private static Leaf descendToLeaf(Node node, byte[] target, List<Step> steps) {
    Node current = node;
    while (current instanceof Inner inner) {
      current = inner.follow(target, steps);
    }
    return (Leaf) current;
  }

  private static Leaf leftmost(Node node) {
    Node current = node;
    while (current instanceof Inner inner) {
      current = inner.left;
    }
    return (Leaf) current;
  }

  private static List<KeyMatch> leaves(Node node) {
    List<KeyMatch> matches = new ArrayList<>();
    Deque<Node> pending = new ArrayDeque<>();
    pending.push(node);
    while (!pending.isEmpty()) {
      Node next = pending.pop();
      if (next instanceof Inner inner) {
        pending.push(inner.right);
        pending.push(inner.left);
      } else {
        matches.add(((Leaf) next).match());
      }
    }
    return matches;
  }

  private static boolean startsWith(byte[] key, byte[] prefix) {
    return key.length >= prefix.length
        && Arrays.equals(key, 0, prefix.length, prefix, 0, prefix.length);
  }

  private static byte[] canonical(String key) {
    if (!CanonicalKey.isValid(key)) {
      throw new IllegalArgumentException("not a canonical key");
    }
    return CanonicalKey.bytes(key);
  }

  /**
   * Encodes a proof: the terminal leaf, if any, then the steps from the bottom up, so that split
   * bits decrease.
   */
  private static byte[] encode(@Nullable Leaf leaf, List<Step> steps) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    if (leaf != null) {
      out.writeBytes(Mpt.uvarint(leaf.bytes.length));
      out.writeBytes(leaf.bytes);
      out.writeBytes(Mpt.uvarint(Hash.SIZE));
      out.writeBytes(leaf.value.toBytes());
    }
    for (int i = steps.size() - 1; i >= 0; i--) {
      out.writeBytes(Mpt.uvarint(steps.get(i).bit()));
      out.writeBytes(steps.get(i).sibling().toBytes());
    }
    return out.toByteArray();
  }

  /** A path step: a split bit and the hash of the sibling subtree not taken. */
  private record Step(int bit, Hash sibling) {}

  private sealed interface Node permits Leaf, Inner {
    Hash hash();

    long count();
  }

  private static final class Leaf implements Node {
    private final String key;
    private final byte[] bytes;
    private final Hash value;
    private final Hash hash;

    Leaf(String key, byte[] bytes, Hash value) {
      this.key = key;
      this.bytes = bytes;
      this.value = value;
      this.hash = Mpt.leafHash(bytes, value);
    }

    KeyMatch match() {
      return new KeyMatch(key, value);
    }

    @Override
    public Hash hash() {
      return hash;
    }

    @Override
    public long count() {
      return 1;
    }
  }

  private static final class Inner implements Node {
    private final int bit;
    private final Node left;
    private final Node right;
    private final Hash hash;
    private final long count;

    Inner(int bit, Node left, Node right) {
      this.bit = bit;
      this.left = left;
      this.right = right;
      this.hash = Mpt.innerHash(bit, left.hash(), right.hash());
      this.count = left.count() + right.count();
    }

    /** The child on the target's side of the split; records the other one as a step. */
    Node follow(byte[] target, List<Step> steps) {
      boolean goRight = Mpt.bit(target, bit) == 1;
      steps.add(new Step(bit, (goRight ? left : right).hash()));
      return goRight ? right : left;
    }

    @Override
    public Hash hash() {
      return hash;
    }

    @Override
    public long count() {
      return count;
    }
  }
}

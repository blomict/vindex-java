package com.blomict.vindex.index;

/** Whether a lookup is for one exact key or for every key starting with a prefix. */
public enum LookupMode {
  /** An exact key: the result is that key, or a proof that it is absent. */
  KEY,
  /** A prefix: the result is every key that starts with it, proven complete. */
  PREFIX
}

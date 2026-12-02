package com.blomict.vindex.cli;

import static com.blomict.vindex.cli.Glasshouse.OK;
import static com.blomict.vindex.cli.Glasshouse.PASS;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.index.CanonicalKey;
import com.blomict.vindex.index.IndexClient;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerifier;
import com.blomict.vindex.index.KeyLookup;
import com.blomict.vindex.index.KeyMatch;
import com.blomict.vindex.index.LookupMode;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.util.List;
import java.util.stream.Collectors;

/** {@code glasshouse lookup}: a verified key or prefix lookup in a verifiable index. */
final class LookupCommand {

  private LookupCommand() {}

  static int run(Options options, PrintStream out) throws IOException {
    options.allowOnly(
        "index",
        "output-log-key",
        "witness",
        "quorum",
        "output-origin",
        "input-origin",
        "key",
        "prefix",
        "entries");
    URI index;
    try {
      index = URI.create(options.required("index"));
    } catch (IllegalArgumentException e) {
      throw new UsageException("--index is not a valid URL");
    }
    Keys keys = Keys.of(options.verifierKeys("output-log-key"), options.verifierKeys("witness"));
    if (keys.logKeys().isEmpty()) {
      throw new UsageException("--output-log-key is required");
    }
    String inputOrigin = options.required("input-origin");
    if (options.has("key") == options.has("prefix")) {
      throw new UsageException("give exactly one of --key and --prefix");
    }
    LookupMode mode = options.has("key") ? LookupMode.KEY : LookupMode.PREFIX;
    String target = options.required(mode == LookupMode.KEY ? "key" : "prefix");
    if (!CanonicalKey.isValid(target)) {
      throw new UsageException("keys are 1 to 1024 printable ASCII characters without spaces");
    }
    int quorum = (int) options.number("quorum", 0, Integer.MAX_VALUE);
    int limit = (int) options.number("entries", 0, 1_000_000, 20);
    IndexClient client;
    try {
      CheckpointPolicy policy =
          keys.policy(options.single("output-origin", keys.logKeys().get(0).name()), quorum);
      client = IndexClient.create(index, IndexVerifier.create(policy, inputOrigin));
    } catch (IllegalArgumentException e) {
      throw new UsageException(String.valueOf(e.getMessage()));
    }

    out.println("Verifiable index " + index + ", over input log " + inputOrigin);
    KeyLookup lookup =
        mode == LookupMode.KEY ? client.lookupKey(target) : client.lookupPrefix(target);
    IndexState state = lookup.state();
    out.println(
        PASS
            + "index state is the latest entry of output log "
            + lookup.outputCheckpoint().origin()
            + " (size "
            + lookup.outputCheckpoint().size()
            + "), "
            + (quorum == 0
                ? "signed by the log"
                : "signed by the log and cosigned by at least "
                    + quorum
                    + (quorum == 1 ? " witness" : " witnesses")));
    out.println(
        "       it covers input log entries ["
            + state.from()
            + ", "
            + state.inputSize()
            + "), MPT root "
            + state.mptRoot());

    List<KeyMatch> matches = lookup.matches();
    if (mode == LookupMode.KEY) {
      out.println(
          PASS
              + target
              + (matches.isEmpty()
                  ? " is not in the index (absence proof verified)"
                  : " is in the index (inclusion proof verified)"));
    } else if (matches.isEmpty()) {
      out.println(PASS + "no key starts with " + target + " (absence proof verified)");
    } else {
      out.println(
          PASS
              + matches.size()
              + (matches.size() == 1 ? " key starts with " : " keys start with ")
              + target
              + ", and the proof shows none is missing:");
    }
    for (KeyMatch match : matches) {
      if (limit == 0) {
        if (mode == LookupMode.PREFIX) {
          out.println("       " + match.key());
        }
        continue;
      }
      List<Long> entries = client.entries(lookup, match, limit);
      String list = entries.stream().map(String::valueOf).collect(Collectors.joining(", "));
      String count =
          entries.size() == limit
              ? "newest " + limit + (limit == 1 ? " entry" : " entries")
              : entries.size() + (entries.size() == 1 ? " entry" : " entries");
      out.println(
          (mode == LookupMode.KEY ? PASS : "       " + match.key() + ": ")
              + count
              + " verified against the key's value log: "
              + list);
    }
    return OK;
  }
}

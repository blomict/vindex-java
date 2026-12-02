package com.blomict.vindex.cli;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.client.CheckpointRejectedException;
import com.blomict.vindex.client.HttpTileReader;
import com.blomict.vindex.client.LogClient;
import com.blomict.vindex.index.IndexVerificationException;
import com.blomict.vindex.indexer.IndexServer;
import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.MalformedNoteException;
import com.blomict.vindex.note.NoteVerificationException;
import com.blomict.vindex.note.NoteVerifier;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.SignedNote;
import com.blomict.vindex.note.VerifiedSignature;
import com.blomict.vindex.note.VerifierKey;
import com.blomict.vindex.tiles.InvalidTileException;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.lang.module.ModuleDescriptor;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * The {@code glasshouse} command: verifies a live c2sp.org/tlog-tiles transparency log.
 *
 * <p>Exit codes: 0 when everything verified, 1 when the log failed verification (a bad signature,
 * too few witnesses, rewritten history or a bad tile), 2 for usage errors and 3 when the log could
 * not be reached.
 */
public final class Glasshouse {

  static final int OK = 0;
  static final int REJECTED = 1;
  static final int USAGE = 2;
  static final int UNREACHABLE = 3;

  static final URI ANDROID_PREFIX =
      URI.create("https://www.gstatic.com/android/binary_transparency/mainline/2026/02/");

  static final String PASS = "[ ok ] ";
  static final String FAIL = "[FAIL] ";

  private static final String USAGE_TEXT =
      """
      Usage:
        glasshouse demo [--url PREFIX]
            Verify Google's Android Mainline Modules Transparency Log: the log's signature, two
            independent witnesses (one post-quantum), that the log only appended entries since
            a checkpoint pinned on 2026-12-02, and every entry of its newest bundle.

        glasshouse verify --url PREFIX --log-key VKEY [options]
            Verify any c2sp.org/tlog-tiles log.
              --url PREFIX      log URL prefix; repeat for mirrors
              --log-key VKEY    the log's verifier key; repeat to accept several
              --witness VKEY    a trusted witness key; repeat for each
              --quorum N        how many distinct witnesses must cosign (default 0)
              --origin ORIGIN   the log's origin (default: the first log key's name)
              --entry INDEX     also verify and print this entry
              --state FILE      remember the checkpoint, and on later runs check that the
                                log only appended since then

        glasshouse lookup --index URL --output-log-key VKEY --input-origin ORIGIN
                          (--key KEY | --prefix PREFIX) [options]
            Look up a key, or every key with a prefix, in a c2sp.org/tlog-vindex verifiable
            index, with proof that the answer is complete.
              --index URL           the index URL, serving /keys and /values
              --output-log-key VKEY the index's output log key; repeat to accept several
              --witness VKEY        a trusted witness key for the output log; repeat for each
              --quorum N            how many distinct witnesses must cosign (default 0)
              --output-origin NAME  the output log's origin (default: the first key's name)
              --input-origin NAME   the origin of the log the index covers
              --entries N           list up to N newest entries per key (default 20)

        glasshouse audit --output-log PREFIX --output-log-key VKEY
                         --input-log PREFIX --input-log-key VKEY [options]
            Audit a c2sp.org/tlog-vindex index: replay its input log through an independent
            implementation of the mapping function, and check every state it published.
              --output-log PREFIX   the index's output log URL prefix; repeat for mirrors
              --output-log-key VKEY the output log's key; repeat to accept several
              --witness VKEY        a trusted witness key for the output log; repeat for each
              --quorum N            how many distinct witnesses must cosign (default 0)
              --output-origin NAME  the output log's origin (default: the first key's name)
              --input-log PREFIX    the input log's URL prefix; repeat for mirrors
              --input-log-key VKEY  the input log's key; repeat to accept several
              --input-origin NAME   the input log's origin (default: the first key's name)
              --from N              the index's start index (default 0)

        glasshouse serve --input-log PREFIX --input-log-key VKEY --output-key-file FILE [options]
            Run a c2sp.org/tlog-vindex index server: follow the input log, publish each new
            state to a signed output log, and answer key, prefix and value lookups.
              --input-log PREFIX     the input log's URL prefix; repeat for mirrors
              --input-log-key VKEY   the input log's key; repeat to accept several
              --input-origin NAME    the input log's origin (default: the first key's name)
              --from N               the first input log entry to index (default 0)
              --output-key-file FILE the output log's private key, from glasshouse keygen
              --output-dir DIR       keep the output log in DIR, as static tiles, and continue
                                     it after a restart (default: memory only)
              --map NAME             the mapping function: fields (every word that is a key,
                                     the default) or first-field (the first word of each line)
              --listen HOST:PORT     where to serve (default 127.0.0.1:8080)
              --page-size N          entries per values page (default 1000)
              --max-prefix-keys N    the most keys a prefix lookup may match (default 10000)
              --poll-ms N            how often to fetch the input checkpoint (default 1000)

        glasshouse keygen --name NAME --out FILE
            Generate an Ed25519 key for an output log named NAME, write its private key to
            FILE (which must not exist), and print its verifier key.

        glasshouse version
            Print the version.

      Exit codes: 0 verified, 1 verification failed, 2 usage error, 3 log unreachable.
      """;

  private final PrintStream out;

  private Glasshouse(PrintStream out) {
    this.out = out;
  }

  /**
   * Runs the command and exits with its status.
   *
   * @param args the command-line arguments
   */
  public static void main(String[] args) {
    System.exit(run(args, System.out, System.err));
  }

  /** Runs the command, returning its exit code. */
  static int run(String[] args, PrintStream out, PrintStream err) {
    return run(args, out, err, ServeCommand::awaitShutdown);
  }

  /**
   * Runs the command, returning its exit code; {@code serving} is called once a server is up, and
   * the server stops when it returns.
   */
  static int run(String[] args, PrintStream out, PrintStream err, Consumer<IndexServer> serving) {
    if (args.length == 0) {
      printLines(err, USAGE_TEXT);
      return USAGE;
    }
    if (List.of("help", "--help", "-h").contains(args[0])) {
      printLines(out, USAGE_TEXT);
      return OK;
    }
    if (List.of("version", "--version").contains(args[0])) {
      out.println("glasshouse " + version());
      return OK;
    }
    Glasshouse glasshouse = new Glasshouse(out);
    try {
      Options options = Options.parse(Arrays.copyOfRange(args, 1, args.length));
      return switch (args[0]) {
        case "demo" -> glasshouse.demo(options);
        case "verify" -> glasshouse.verify(options);
        case "lookup" -> LookupCommand.run(options, out);
        case "audit" -> AuditCommand.run(options, out);
        case "serve" -> ServeCommand.run(options, out, err, serving);
        case "keygen" -> ServeCommand.keygen(options, out);
        default -> throw new UsageException("unknown command: " + args[0]);
      };
    } catch (UsageException e) {
      err.println("glasshouse: " + e.getMessage());
      err.println("Run 'glasshouse help' for usage.");
      return USAGE;
    } catch (MalformedNoteException
        | NoteVerificationException
        | CheckpointRejectedException
        | InvalidTileException
        | IndexVerificationException e) {
      out.println(FAIL + e.getMessage());
      return REJECTED;
    } catch (IOException e) {
      err.println("glasshouse: " + describe(e));
      return UNREACHABLE;
    }
  }

  private int demo(Options options) throws IOException {
    options.allowOnly("url");
    List<URI> prefixes = options.urls().isEmpty() ? List.of(ANDROID_PREFIX) : options.urls();
    Keys keys = Keys.parse(resource("android-2026-1.keys"));
    CheckpointPolicy policy = keys.policy(keys.logKeys().get(0).name(), 2);
    out.println("Android Mainline Modules Transparency Log, " + prefixes.get(0));

    Checkpoint pinned = policy.verify(resource("android-2026-1.checkpoint"));
    out.println(PASS + "pinned checkpoint of 2026-12-02 verified: " + pinned.size() + " entries");

    HttpTileReader reader = HttpTileReader.create(prefixes);
    LogClient client = LogClient.create(policy, reader);
    Checkpoint latest = verifyAndPrint(reader.readCheckpoint(), policy, keys, 2);
    TiledTree tree = client.tree(latest);
    if (!checkConsistency(tree, pinned, "the pinned checkpoint")) {
      return REJECTED;
    }

    long bundle = (latest.size() - 1) / TileId.FULL_WIDTH;
    List<byte[]> entries = tree.readEntries(bundle);
    out.println(
        PASS
            + "verified all "
            + entries.size()
            + " entries of the newest bundle against the checkpoint; the last ones:");
    for (int j = Math.max(0, entries.size() - 3); j < entries.size(); j++) {
      long index = bundle * TileId.FULL_WIDTH + j;
      out.println("       #" + index + "  " + describeApkEntry(entries.get(j)));
    }
    return OK;
  }

  private int verify(Options options) throws IOException {
    options.allowOnly("url", "log-key", "witness", "quorum", "origin", "entry", "state");
    if (options.urls().isEmpty()) {
      throw new UsageException("--url is required");
    }
    Keys keys = Keys.of(options.verifierKeys("log-key"), options.verifierKeys("witness"));
    if (keys.logKeys().isEmpty()) {
      throw new UsageException("--log-key is required");
    }
    String origin = options.single("origin", keys.logKeys().get(0).name());
    int quorum = (int) options.number("quorum", 0, Integer.MAX_VALUE);
    CheckpointPolicy policy;
    try {
      policy = keys.policy(origin, quorum);
    } catch (IllegalArgumentException e) {
      throw new UsageException(String.valueOf(e.getMessage()));
    }

    Path state = options.path("state");
    Checkpoint previous = null;
    if (state != null && Files.exists(state)) {
      previous = policy.verify(Files.readAllBytes(state));
      out.println(PASS + "saved checkpoint verified: " + previous.size() + " entries");
    }

    HttpTileReader reader = HttpTileReader.create(options.urls());
    LogClient client = LogClient.create(policy, reader);
    byte[] signed = reader.readCheckpoint();
    Checkpoint latest = verifyAndPrint(signed, policy, keys, quorum);
    out.println(
        "       " + latest.origin() + ", size " + latest.size() + ", root " + latest.rootHash());
    TiledTree tree = client.tree(latest);
    if (previous != null && !checkConsistency(tree, previous, "the saved checkpoint")) {
      return REJECTED;
    }

    Long entry = options.has("entry") ? options.number("entry", 0, Long.MAX_VALUE) : null;
    if (entry != null) {
      if (entry >= latest.size()) {
        out.println(FAIL + "entry " + entry + " is not in the log, which has " + latest.size());
        return REJECTED;
      }
      byte[] data =
          tree.readEntries(entry / TileId.FULL_WIDTH).get((int) (entry % TileId.FULL_WIDTH));
      out.println(PASS + "entry " + entry + " is in the log:");
      printable(data).lines().forEach(line -> out.println("       " + line));
    }

    if (state != null) {
      save(state, signed);
      out.println(PASS + "saved this checkpoint to " + state);
    }
    return OK;
  }

  /** Prints each trusted signature on the checkpoint, then applies the policy. */
  private Checkpoint verifyAndPrint(byte[] signed, CheckpointPolicy policy, Keys keys, int quorum) {
    List<VerifierKey> all = new ArrayList<>(keys.logKeys());
    all.addAll(keys.witnessKeys());
    for (VerifiedSignature s : NoteVerifier.of(all).verify(SignedNote.parse(signed)).signatures()) {
      String role =
          keys.logKeys().contains(s.key()) ? "signed by log     " : "cosigned by witness ";
      String time =
          s.timestamp().isPresent() ? ", " + Instant.ofEpochSecond(s.timestamp().getAsLong()) : "";
      out.println(PASS + role + s.key().name() + " (" + algorithm(s.key().type()) + time + ")");
    }
    Checkpoint checkpoint = policy.verify(signed);
    out.println(
        PASS
            + "latest checkpoint accepted: "
            + (quorum == 0
                ? "signed by the log (no witnesses required)"
                : "signed by the log and cosigned by at least "
                    + quorum
                    + (quorum == 1 ? " witness" : " witnesses")));
    return checkpoint;
  }

  private boolean checkConsistency(TiledTree tree, Checkpoint older, String what)
      throws IOException {
    Verification verification = tree.verifyConsistency(older);
    long newSize = tree.checkpoint().size();
    if (verification instanceof Verification.Invalid invalid) {
      out.println(
          FAIL
              + "the log is inconsistent with "
              + what
              + " ("
              + older.size()
              + " -> "
              + newSize
              + " entries: "
              + invalid.reason()
              + "). It rewrote its history or is showing you a different view.");
      return false;
    }
    if (older.size() == newSize) {
      out.println(PASS + "no new entries since " + what + ", and the same root hash");
    } else {
      out.println(
          PASS
              + "the log only appended since "
              + what
              + ": "
              + older.size()
              + " -> "
              + newSize
              + " entries, consistency proof verified");
    }
    return true;
  }

  private static String algorithm(SignatureType type) {
    return switch (type) {
      case ED25519, COSIGNATURE_ED25519 -> "Ed25519";
      case COSIGNATURE_ML_DSA_44 -> "ML-DSA-44, post-quantum";
    };
  }

  /** Android entries are "sha256 \n SHA256(APK) \n package \n version \n". */
  static String describeApkEntry(byte[] entry) {
    List<String> lines = printable(entry).lines().toList();
    if (lines.size() == 4 && lines.get(1).equals("SHA256(APK)")) {
      return lines.get(2) + " version " + lines.get(3) + ", APK SHA-256 " + lines.get(0);
    }
    return printable(entry);
  }

  /** The entry as text if it is printable UTF-8, otherwise as base64. */
  static String printable(byte[] data) {
    try {
      String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
      if (text.codePoints().allMatch(c -> c == '\n' || (c >= 0x20 && c != 0x7f))) {
        return text;
      }
    } catch (CharacterCodingException e) {
      // not text
    }
    return "base64:" + Base64.getEncoder().encodeToString(data);
  }

  /** The release version recorded in the module descriptor, or "development" without one. */
  static String version() {
    ModuleDescriptor descriptor = Glasshouse.class.getModule().getDescriptor();
    return descriptor == null ? "development" : descriptor.rawVersion().orElse("development");
  }

  /** Prints text line by line, so every line ends with the platform's line separator. */
  private static void printLines(PrintStream stream, String text) {
    text.lines().forEach(stream::println);
  }

  /** Replaces the state file atomically, so a crash never leaves a half-written checkpoint. */
  private static void save(Path state, byte[] signed) throws IOException {
    Path parent = state.toAbsolutePath().getParent();
    Path temp = Files.createTempFile(parent, ".glasshouse-", ".tmp");
    try {
      Files.write(temp, signed);
      try {
        Files.move(
            temp, state, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
      } catch (AtomicMoveNotSupportedException e) {
        Files.move(temp, state, StandardCopyOption.REPLACE_EXISTING);
      }
    } finally {
      Files.deleteIfExists(temp);
    }
  }

  private static String describe(IOException e) {
    StringBuilder message = new StringBuilder(String.valueOf(e.getMessage()));
    for (Throwable cause : e.getSuppressed()) {
      message
          .append(System.lineSeparator())
          .append("  ")
          .append(cause.getClass().getSimpleName())
          .append(": ")
          .append(cause.getMessage());
    }
    return message.toString();
  }

  private static byte[] resource(String name) {
    try (InputStream in =
        Objects.requireNonNull(Glasshouse.class.getResourceAsStream(name), name)) {
      return in.readAllBytes();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}

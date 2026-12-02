package com.blomict.vindex.cli;

import static com.blomict.vindex.cli.Glasshouse.FAIL;
import static com.blomict.vindex.cli.Glasshouse.OK;
import static com.blomict.vindex.cli.Glasshouse.PASS;
import static com.blomict.vindex.cli.Glasshouse.REJECTED;

import com.blomict.vindex.auditor.AuditException;
import com.blomict.vindex.auditor.IndexAuditor;
import com.blomict.vindex.auditor.WhitespaceFields;
import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.client.HttpTileReader;
import com.blomict.vindex.client.LogClient;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.note.Checkpoint;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.util.List;

/** {@code glasshouse audit}: replays an index's input log and checks every state it published. */
final class AuditCommand {

  private AuditCommand() {}

  static int run(Options options, PrintStream out) throws IOException {
    options.allowOnly(
        "output-log",
        "output-log-key",
        "witness",
        "quorum",
        "output-origin",
        "input-log",
        "input-log-key",
        "input-origin",
        "from");
    List<URI> outputUrls = urls(options, "output-log");
    List<URI> inputUrls = urls(options, "input-log");
    Keys outputKeys =
        Keys.of(options.verifierKeys("output-log-key"), options.verifierKeys("witness"));
    if (outputKeys.logKeys().isEmpty()) {
      throw new UsageException("--output-log-key is required");
    }
    Keys inputKeys = Keys.of(options.verifierKeys("input-log-key"), List.of());
    if (inputKeys.logKeys().isEmpty()) {
      throw new UsageException("--input-log-key is required");
    }
    int quorum = (int) options.number("quorum", 0, Integer.MAX_VALUE);
    long from = options.number("from", 0, Long.MAX_VALUE, 0);
    String inputOrigin = options.single("input-origin", inputKeys.logKeys().get(0).name());
    CheckpointPolicy outputPolicy;
    CheckpointPolicy inputPolicy;
    try {
      outputPolicy =
          outputKeys.policy(
              options.single("output-origin", outputKeys.logKeys().get(0).name()), quorum);
      inputPolicy = inputKeys.policy(inputOrigin, 0);
    } catch (IllegalArgumentException e) {
      throw new UsageException(String.valueOf(e.getMessage()));
    }
    LogClient output = LogClient.create(outputPolicy, HttpTileReader.create(outputUrls));
    LogClient input = LogClient.create(inputPolicy, HttpTileReader.create(inputUrls));

    out.println(
        "Auditing the index in output log " + outputPolicy.origin() + ", over " + inputOrigin);
    out.println(
        "       mapping function: the whitespace-separated fields of each entry that are canonical keys");
    Checkpoint outputCheckpoint = output.fetchCheckpoint();
    out.println(
        PASS
            + "output log checkpoint verified: "
            + plural(outputCheckpoint.size(), "state", "states")
            + (quorum == 0
                ? ""
                : ", cosigned by at least " + plural(quorum, "witness", "witnesses")));
    Checkpoint inputCheckpoint = input.fetchCheckpoint();
    out.println(
        PASS
            + "input log checkpoint verified: "
            + plural(inputCheckpoint.size(), "entry", "entries"));

    IndexAuditor auditor = IndexAuditor.create(inputOrigin, from, new WhitespaceFields());
    try {
      auditor.audit(
          output.tree(outputCheckpoint),
          input.tree(inputCheckpoint),
          audited -> {
            IndexState state = audited.state();
            out.println(
                PASS
                    + "state "
                    + audited.index()
                    + ": entries ["
                    + state.from()
                    + ", "
                    + state.inputSize()
                    + ") give "
                    + plural(audited.keyCount(), "key", "keys")
                    + " and MPT root "
                    + state.mptRoot());
          });
    } catch (AuditException e) {
      out.println(FAIL + e.getMessage());
      if (e.reason() != AuditException.Reason.OUTPUT_LOG_FORKED
          && e.reason() != AuditException.Reason.INPUT_LOG_FORKED) {
        out.println(
            "       the operator published a false state: entry "
                + e.stateIndex()
                + " of the output log at this checkpoint is the evidence");
      }
      return REJECTED;
    }
    if (auditor.auditedStates() < outputCheckpoint.size()) {
      out.println(
          "       state "
              + auditor.auditedStates()
              + " covers input entries beyond the input checkpoint; audit again later");
    } else {
      out.println(PASS + "every state in the output log is true");
    }
    return OK;
  }

  private static List<URI> urls(Options options, String name) {
    List<URI> urls = options.urls(name);
    if (urls.isEmpty()) {
      throw new UsageException("--" + name + " is required");
    }
    return urls;
  }

  private static String plural(long count, String one, String many) {
    return count + " " + (count == 1 ? one : many);
  }
}

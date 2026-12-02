package com.blomict.vindex.cli;

import com.blomict.vindex.note.VerifierKey;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** Parsed {@code --name value} options; every option takes exactly one value. */
final class Options {

  private static final Set<String> REPEATABLE =
      Set.of(
          "url",
          "log-key",
          "output-log-key",
          "witness",
          "input-log",
          "output-log",
          "input-log-key");

  private final Map<String, List<String>> values;

  private Options(Map<String, List<String>> values) {
    this.values = values;
  }

  static Options parse(String[] args) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    for (int i = 0; i < args.length; i += 2) {
      if (!args[i].startsWith("--") || args[i].length() == 2) {
        throw new UsageException("expected an option, got: " + args[i]);
      }
      String name = args[i].substring(2);
      if (i + 1 >= args.length) {
        throw new UsageException("--" + name + " needs a value");
      }
      List<String> list = values.computeIfAbsent(name, k -> new ArrayList<>());
      if (!list.isEmpty() && !REPEATABLE.contains(name)) {
        throw new UsageException("--" + name + " can only be given once");
      }
      list.add(args[i + 1]);
    }
    return new Options(values);
  }

  void allowOnly(String... names) {
    Set<String> allowed = Set.of(names);
    for (String name : values.keySet()) {
      if (!allowed.contains(name)) {
        throw new UsageException("unknown option for this command: --" + name);
      }
    }
  }

  boolean has(String name) {
    return values.containsKey(name);
  }

  List<String> all(String name) {
    return values.getOrDefault(name, List.of());
  }

  String single(String name, String fallback) {
    List<String> list = all(name);
    return list.isEmpty() ? fallback : list.get(0);
  }

  @Nullable Path path(String name) {
    return has(name) ? Path.of(all(name).get(0)) : null;
  }

  long number(String name, long min, long max) {
    return number(name, min, max, min);
  }

  long number(String name, long min, long max, long fallback) {
    String text = single(name, Long.toString(fallback));
    long value;
    try {
      value = Long.parseLong(text);
    } catch (NumberFormatException e) {
      throw new UsageException("--" + name + " must be a number");
    }
    if (value < min || value > max) {
      throw new UsageException("--" + name + " must be from " + min + " to " + max);
    }
    return value;
  }

  String required(String name) {
    if (!has(name)) {
      throw new UsageException("--" + name + " is required");
    }
    return all(name).get(0);
  }

  List<URI> urls() {
    return urls("url");
  }

  List<URI> urls(String name) {
    List<URI> urls = new ArrayList<>();
    for (String url : all(name)) {
      try {
        urls.add(URI.create(url));
      } catch (IllegalArgumentException e) {
        throw new UsageException("--" + name + " is not a valid URL: " + url);
      }
    }
    return urls;
  }

  List<VerifierKey> verifierKeys(String name) {
    List<VerifierKey> keys = new ArrayList<>();
    for (String vkey : all(name)) {
      try {
        keys.add(VerifierKey.parse(vkey));
      } catch (IllegalArgumentException e) {
        throw new UsageException("--" + name + " is not a valid verifier key: " + e.getMessage());
      }
    }
    return keys;
  }
}

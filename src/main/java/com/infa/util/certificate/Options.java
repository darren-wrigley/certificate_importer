package com.infa.util.certificate;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parsed command line. */
final class Options {
    private static final Pattern ENV_VAR = Pattern.compile("\\$\\{([A-Za-z0-9_]+)\\}|\\$([A-Za-z0-9_]+)");

    final List<String> urls = new ArrayList<>();
    String keystore;
    /** null means "not supplied, prompt for it". */
    String storepass;
    String certsDir = "./certs";
    int timeoutSeconds = 15;
    boolean assumeYes;

    /**
     * @throws IllegalArgumentException with a user-facing message
     */
    static Options parse(String[] args, Map<String, String> env) {
        Options o = new Options();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            String name = arg;
            String value = null;
            int eq = arg.indexOf('=');
            if (arg.startsWith("--") && eq > 0) {
                name = arg.substring(0, eq);
                value = arg.substring(eq + 1);
            }
            switch (name) {
            case "--url":
                o.urls.add(valueOf(name, value, args, i));
                i += value == null ? 1 : 0;
                break;
            case "--keystore":
                o.keystore = valueOf(name, value, args, i);
                i += value == null ? 1 : 0;
                break;
            case "--storepass":
                // "--storepass=" (empty) is a legitimate empty password
                o.storepass = valueOf(name, value, args, i);
                i += value == null ? 1 : 0;
                break;
            case "--certs-dir":
                o.certsDir = valueOf(name, value, args, i);
                i += value == null ? 1 : 0;
                break;
            case "--timeout":
                o.timeoutSeconds = parseTimeout(valueOf(name, value, args, i));
                i += value == null ? 1 : 0;
                break;
            case "--yes":
            case "-y":
                o.assumeYes = true;
                break;
            default:
                throw new IllegalArgumentException("unknown parameter: " + arg);
            }
        }
        if (o.urls.isEmpty()) {
            throw new IllegalArgumentException("at least one --url is required");
        }
        if (o.keystore == null || o.keystore.isEmpty()) {
            throw new IllegalArgumentException("--keystore is required");
        }
        o.keystore = replaceEnvVars(o.keystore, env);
        o.certsDir = replaceEnvVars(o.certsDir, env);
        return o;
    }

    private static String valueOf(String name, String inline, String[] args, int index) {
        if (inline != null) {
            return inline;
        }
        if (index + 1 >= args.length) {
            throw new IllegalArgumentException(name + " needs a value");
        }
        return args[index + 1];
    }

    private static int parseTimeout(String text) {
        try {
            int seconds = Integer.parseInt(text);
            if (seconds > 0) {
                return seconds;
            }
        } catch (NumberFormatException e) {
            // fall through
        }
        throw new IllegalArgumentException("--timeout must be a positive number of seconds");
    }

    /** Replace $NAME and ${NAME} with environment values (exact name, then upper case). */
    static String replaceEnvVars(String text, Map<String, String> env) {
        Matcher m = ENV_VAR.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String name = m.group(1) != null ? m.group(1) : m.group(2);
            String value = env.get(name);
            if (value == null) {
                value = env.get(name.toUpperCase());
            }
            if (value == null) {
                throw new IllegalArgumentException("environment variable not set: " + name);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(value));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}

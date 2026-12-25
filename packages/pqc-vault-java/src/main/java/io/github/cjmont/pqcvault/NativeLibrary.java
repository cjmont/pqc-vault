package io.github.cjmont.pqcvault;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.Properties;

/**
 * Finds and loads the native library, once.
 *
 * <p>By default the library for the running platform is unpacked from this JAR
 * into a new file of the temporary directory and loaded from there. The file
 * is created for the current user only. Outside Windows it is removed as soon
 * as it is loaded; on Windows a loaded library cannot be removed, so files a
 * previous run left behind are removed at the next start.
 */
final class NativeLibrary {
    private NativeLibrary() {}

    /** System property: a library file to load instead of the one in the JAR. */
    static final String PATH_PROPERTY = "pqcvault.library.path";

    /** System property: the directory to unpack the library to. */
    static final String TMPDIR_PROPERTY = "pqcvault.tmpdir";

    private static final String PREFIX = "pqc-vault-jni-";

    /** Files of other processes younger than this are never removed. */
    private static final long STALE_AFTER_MILLIS = 60L * 60L * 1000L;

    private static volatile boolean loaded;
    private static String failure;
    private static Throwable failureCause;

    /** Loads the library on the first call. Throws the same error on every call if that failed. */
    static void ensureLoaded() {
        if (!loaded) {
            load();
        }
    }

    private static synchronized void load() {
        if (loaded) {
            return;
        }
        if (failure == null) {
            try {
                loadOnce();
                checkVersion();
                loaded = true;
                return;
            } catch (UnsatisfiedLinkError | RuntimeException | IOException error) {
                failure = error.getMessage() == null ? error.toString() : error.getMessage();
                failureCause = error;
            }
        }
        UnsatisfiedLinkError error = new UnsatisfiedLinkError(failure);
        error.initCause(failureCause);
        throw error;
    }

    private static void loadOnce() throws IOException {
        String explicit = System.getProperty(PATH_PROPERTY);
        if (explicit != null && !explicit.isEmpty()) {
            System.load(new File(explicit).getAbsolutePath());
            return;
        }

        String platform = platform();
        String fileName = fileName(platform);
        String resource = "native/" + platform + "/" + fileName;
        try (InputStream library = NativeLibrary.class.getResourceAsStream(resource)) {
            if (library == null) {
                throw new UnsatisfiedLinkError(
                        "pqc-vault: this JAR has no native library for " + platform
                                + ". Build one from the repository and name the file in -D"
                                + PATH_PROPERTY + ".");
            }
            loadFrom(library, fileName.substring(fileName.lastIndexOf('.')), platform.startsWith("windows"));
        }
    }

    private static void loadFrom(InputStream library, String suffix, boolean windows) throws IOException {
        String configured = System.getProperty(TMPDIR_PROPERTY);
        Path directory = Paths.get(
                configured != null && !configured.isEmpty() ? configured : System.getProperty("java.io.tmpdir"));
        if (windows) {
            removeStale(directory, suffix);
        }

        // Created empty, with permissions for the current user only, under a
        // name nobody else can predict.
        Path file = Files.createTempFile(directory, PREFIX, suffix);
        try {
            try (OutputStream out = Files.newOutputStream(file)) {
                byte[] buffer = new byte[64 * 1024];
                for (int read = library.read(buffer); read != -1; read = library.read(buffer)) {
                    out.write(buffer, 0, read);
                }
            }
            try {
                System.load(file.toAbsolutePath().toString());
            } catch (UnsatisfiedLinkError error) {
                UnsatisfiedLinkError explained = new UnsatisfiedLinkError(
                        "pqc-vault: the native library could not be loaded from " + directory + " ("
                                + error.getMessage() + "). If that directory does not allow running code,"
                                + " name another one in -D" + TMPDIR_PROPERTY + ".");
                explained.initCause(error);
                throw explained;
            }
        } finally {
            if (windows) {
                // Still loaded, so this fails now; the file is removed at exit
                // if the JVM can, and by `removeStale` of a later run if not.
                file.toFile().deleteOnExit();
            } else {
                Files.deleteIfExists(file);
            }
        }
    }

    /** Removes libraries earlier runs left in {@code directory}. A library still in use cannot be deleted. */
    private static void removeStale(Path directory, String suffix) {
        long now = System.currentTimeMillis();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, PREFIX + "*" + suffix)) {
            for (Path file : files) {
                try {
                    // A young file may belong to a process that has not loaded it yet.
                    if (now - Files.getLastModifiedTime(file).toMillis() > STALE_AFTER_MILLIS) {
                        Files.deleteIfExists(file);
                    }
                } catch (IOException | RuntimeException ignored) {
                    // In use, or not ours to delete.
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Housekeeping only.
        }
    }

    /** A library of another version would read and write the same arrays differently. */
    private static void checkVersion() throws IOException {
        String expected = version();
        byte[] reported = Native.nativeVersion();
        String actual = reported == null ? "unknown" : new String(reported, StandardCharsets.US_ASCII);
        if (!expected.equals(actual)) {
            throw new UnsatisfiedLinkError(
                    "pqc-vault: the native library is version " + actual + " and this JAR is version " + expected);
        }
    }

    /** The version of this JAR. */
    static String version() throws IOException {
        Properties properties = new Properties();
        try (InputStream in = NativeLibrary.class.getResourceAsStream("pqc-vault.properties")) {
            if (in == null) {
                throw new IOException("pqc-vault: pqc-vault.properties is missing from the JAR");
            }
            properties.load(in);
        }
        return properties.getProperty("version");
    }

    /** The directory of this platform's library inside the JAR, for example {@code linux-musl-aarch64}. */
    static String platform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String runtime = System.getProperty("java.runtime.name", "") + System.getProperty("java.vm.name", "");

        String cpu;
        if (arch.equals("amd64") || arch.equals("x86_64") || arch.equals("x64")) {
            cpu = "x86_64";
        } else if (arch.equals("aarch64") || arch.equals("arm64")) {
            cpu = "aarch64";
        } else {
            throw unsupported(os, arch);
        }

        if (runtime.contains("Android") || runtime.contains("Dalvik")) {
            throw unsupported("android", arch);
        }
        if (os.startsWith("linux")) {
            return (isMusl(cpu) ? "linux-musl-" : "linux-") + cpu;
        }
        if (os.startsWith("mac") || os.startsWith("darwin")) {
            return "macos-" + cpu;
        }
        if (os.startsWith("windows")) {
            return "windows-" + cpu;
        }
        throw unsupported(os, arch);
    }

    private static UnsatisfiedLinkError unsupported(String os, String arch) {
        return new UnsatisfiedLinkError(
                "pqc-vault: no native library for " + os + " on " + arch
                        + ". Supported: Linux (glibc and musl), macOS and Windows, on x64 and arm64.");
    }

    private static String fileName(String platform) {
        if (platform.startsWith("windows")) {
            return "pqc_vault_jni.dll";
        }
        return platform.startsWith("macos") ? "libpqc_vault_jni.dylib" : "libpqc_vault_jni.so";
    }

    /**
     * Whether this JVM runs on musl (Alpine) and not on glibc. The JVM's own
     * memory map says which C library it loaded; if that cannot be read, the
     * presence of the musl loader and the absence of the glibc one decide.
     */
    private static boolean isMusl(String cpu) {
        try (BufferedReader maps = new BufferedReader(new InputStreamReader(
                Files.newInputStream(Paths.get("/proc/self/maps")), StandardCharsets.UTF_8))) {
            boolean sawLibc = false;
            for (String line = maps.readLine(); line != null; line = maps.readLine()) {
                if (line.contains("musl")) {
                    return true;
                }
                sawLibc |= line.contains("libc.so") || line.contains("libc-") || line.contains("ld-linux");
            }
            if (sawLibc) {
                return false;
            }
        } catch (IOException | RuntimeException ignored) {
            // Fall through to the loader check.
        }
        String glibcLoader = cpu.equals("x86_64") ? "/lib64/ld-linux-x86-64.so.2" : "/lib/ld-linux-aarch64.so.1";
        return Files.exists(Paths.get("/lib/ld-musl-" + cpu + ".so.1")) && !Files.exists(Paths.get(glibcLoader));
    }
}

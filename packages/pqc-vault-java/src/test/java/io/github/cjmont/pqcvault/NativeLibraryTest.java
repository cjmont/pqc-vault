package io.github.cjmont.pqcvault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** How the native library is found. */
class NativeLibraryTest {
    private static final List<String> PLATFORMS = Arrays.asList(
            "linux-x86_64/libpqc_vault_jni.so",
            "linux-aarch64/libpqc_vault_jni.so",
            "linux-musl-x86_64/libpqc_vault_jni.so",
            "linux-musl-aarch64/libpqc_vault_jni.so",
            "macos-x86_64/libpqc_vault_jni.dylib",
            "macos-aarch64/libpqc_vault_jni.dylib",
            "windows-x86_64/pqc_vault_jni.dll",
            "windows-aarch64/pqc_vault_jni.dll");

    @Test
    void thisPlatformIsOneOfTheEight() {
        String platform = NativeLibrary.platform();
        assertTrue(PLATFORMS.stream().anyMatch(file -> file.startsWith(platform + "/")), platform);
    }

    @Test
    void theLoadedLibraryHasTheVersionOfTheJar() throws Exception {
        NativeLibrary.ensureLoaded();
        assertEquals(NativeLibrary.version(), new String(Native.nativeVersion(), StandardCharsets.US_ASCII));
        assertTrue(NativeLibrary.version().matches("\\d+\\.\\d+\\.\\d+.*"), NativeLibrary.version());
    }

    @Test
    void loadingTwiceIsHarmless() {
        NativeLibrary.ensureLoaded();
        NativeLibrary.ensureLoaded();
        assertNotNull(PqcVault.generateKeypair());
    }

    /** Only in the build that assembles the published JAR. */
    @Test
    void theJarCarriesEveryPlatform() throws Exception {
        assumeTrue(Boolean.getBoolean("pqcvault.require.all.platforms"), "not the build of the published JAR");
        for (String file : PLATFORMS) {
            try (InputStream library = NativeLibrary.class.getResourceAsStream("native/" + file)) {
                assertNotNull(library, file);
                assertTrue(library.read(new byte[4096]) > 1000, file);
            }
        }
    }
}

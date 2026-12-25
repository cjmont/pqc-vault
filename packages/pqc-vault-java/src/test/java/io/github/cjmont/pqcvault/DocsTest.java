package io.github.cjmont.pqcvault;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every Java example of the documentation that uses pqc-vault runs.
 *
 * <p>Each {@code java} block of this package's README, of the repository's
 * README and of the site sources ({@code site/<lang>/*.md}) that imports the
 * library is a complete program: it is run on its own, in a new JVM, with the
 * library on the class path, and must exit without an error. (The examples
 * that use only the JDK are run by {@code scripts/build-docs.mjs}.)
 */
class DocsTest {
    private static final Pattern BLOCK = Pattern.compile("(?ms)^```java\\n(.*?)^```");

    private static Path repository() {
        return Paths.get(System.getProperty("pqcvault.repository", "../..")).toAbsolutePath().normalize();
    }

    static Stream<Arguments> examples() throws IOException {
        Path repository = repository();
        List<Path> sources = new ArrayList<>();
        sources.add(repository.resolve("packages/pqc-vault-java/README.md"));
        sources.add(repository.resolve("README.md"));
        Path site = repository.resolve("site");
        if (Files.isDirectory(site)) {
            try (DirectoryStream<Path> languages = Files.newDirectoryStream(site, Files::isDirectory)) {
                for (Path language : languages) {
                    try (DirectoryStream<Path> pages = Files.newDirectoryStream(language, "*.md")) {
                        for (Path page : pages) {
                            sources.add(page);
                        }
                    }
                }
            }
        }

        List<Arguments> found = new ArrayList<>();
        for (Path source : sources) {
            if (!Files.isRegularFile(source)) {
                continue;
            }
            String text = new String(Files.readAllBytes(source), UTF_8).replace("\r\n", "\n");
            Matcher block = BLOCK.matcher(text);
            for (int number = 1; block.find(); number++) {
                if (block.group(1).contains("io.github.cjmont.pqcvault")) {
                    String name = repository.relativize(source).toString().replace('\\', '/') + "#" + number;
                    found.add(Arguments.of(name, block.group(1)));
                }
            }
        }
        return found.stream();
    }

    private static int javaVersion() {
        String specification = System.getProperty("java.specification.version", "8");
        return Integer.parseInt(specification.startsWith("1.") ? specification.substring(2) : specification);
    }

    @Test
    void thereAreExamples() throws IOException {
        assumeTrue(Files.isRegularFile(repository().resolve("packages/pqc-vault-java/README.md")),
                "not running from the repository");
        assertFalse(examples().count() < 5, "the README of the package has Java examples");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("examples")
    void exampleRuns(String name, String code, @TempDir Path directory) throws Exception {
        // Running a source file directly needs Java 11.
        assumeTrue(javaVersion() >= 11, "the examples are run with the source launcher of Java 11 and newer");

        Path program = directory.resolve("Example.java");
        Files.write(program, code.getBytes(UTF_8));
        Path output = directory.resolve("output.txt");

        List<String> command = new ArrayList<>();
        command.add(Paths.get(System.getProperty("java.home"), "bin", "java").toString());
        if (javaVersion() >= 24) {
            command.add("--enable-native-access=ALL-UNNAMED");
        }
        String library = System.getProperty("pqcvault.library.path", "");
        if (!library.isEmpty()) {
            command.add("-Dpqcvault.library.path=" + new File(library).getAbsolutePath());
        }
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(program.toString());

        Process process = new ProcessBuilder(command)
                .directory(directory.toFile())
                .redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start();
        if (!process.waitFor(180, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError(name + " did not finish");
        }
        assertEquals(0, process.exitValue(), () -> {
            try {
                return name + "\n" + new String(Files.readAllBytes(output), UTF_8);
            } catch (IOException error) {
                return name;
            }
        });
    }
}

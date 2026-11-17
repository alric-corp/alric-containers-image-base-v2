import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Arrays;

/** Stdlib consumer: the dev JDK compiles this class; the runtime JRE executes it. */
public final class Main {
    public static void main(String[] args) throws Exception {
        int major = Runtime.version().feature();
        String arch = System.getProperty("os.arch");
        String status = Files.readString(Path.of("/proc/self/status"));
        String uid = status.lines().filter(line -> line.startsWith("Uid:")).findFirst().orElseThrow();
        String gid = status.lines().filter(line -> line.startsWith("Gid:")).findFirst().orElseThrow();
        boolean identity = Arrays.stream(uid.substring(4).trim().split("\\s+")).allMatch("10000"::equals)
                && Arrays.stream(gid.substring(4).trim().split("\\s+")).allMatch("10000"::equals);
        int result = 0;
        for (int number : new int[] {1, 2, 3, 4, 5}) result += number * number;
        if ((major != 21 && major != 25) || !System.getProperty("os.name").equals("Linux")
                || !(arch.equals("aarch64") || arch.equals("amd64")) || !identity || result != 55)
            throw new IllegalStateException("unexpected runtime, platform, identity or result");
        Path trust = Path.of(System.getProperty("java.home"), "lib", "security", "cacerts");
        int certificates = KeyStore.getInstance(trust.toFile(), "changeit".toCharArray()).size();
        if (certificates == 0) throw new IllegalStateException("empty default trust store");
        System.out.printf("{\"status\":\"ok\",\"result\":%d,\"java_version\":\"%s\","
                + "\"platform\":\"linux/%s\",\"uid\":10000,\"gid\":10000,\"trust_store_entries\":%d}%n",
                result, Runtime.version(), arch, certificates);
    }
}

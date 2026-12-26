package com.example.vault;

import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.springframework.stereotype.Service;

@Service
public class RecordCipher {
    private final byte[] publicKey;
    private final byte[] secretKey;

    public RecordCipher(VaultProperties properties) {
        this.publicKey = Base64.getDecoder().decode(properties.publicKey());
        // A service that only writes records does not get the secret key.
        String secret = properties.secretKey();
        this.secretKey = secret == null || secret.isEmpty() ? null : Base64.getDecoder().decode(secret);

        // Fail at startup, not on the first request: a key that is not valid throws here.
        PqcVault.seal(new byte[0], publicKey);
        if (secretKey != null && !Arrays.equals(PqcVault.publicKeyFromSecret(secretKey), publicKey)) {
            throw new IllegalStateException("pqcvault.public-key and pqcvault.secret-key are not a pair");
        }
    }

    // The place says where the value belongs, for example "customers/842/note".
    // It is not stored: the value only opens again with the same place.
    public byte[] seal(String text, String place) {
        return PqcVault.seal(text.getBytes(StandardCharsets.UTF_8), publicKey, bytes(place));
    }

    public String open(byte[] sealed, String place) {
        if (secretKey == null) {
            throw new IllegalStateException("this service has no secret key: it writes records and cannot read them");
        }
        return new String(PqcVault.open(sealed, secretKey, bytes(place)), StandardCharsets.UTF_8);
    }

    private static byte[] bytes(String place) {
        return place == null ? null : place.getBytes(StandardCharsets.UTF_8);
    }
}

package com.example.vault;

import org.springframework.boot.context.properties.ConfigurationProperties;

// The keys as base64 text: pqcvault.public-key and pqcvault.secret-key.
@ConfigurationProperties("pqcvault")
public record VaultProperties(String publicKey, String secretKey) {
}

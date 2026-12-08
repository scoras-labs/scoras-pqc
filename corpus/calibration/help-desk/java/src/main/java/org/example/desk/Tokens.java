package org.example.desk;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;

final class Tokens {
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final SecureRandom SECURE = new SecureRandom();

    private Tokens() {
    }

    static String sessionToken() {
        Random random = new Random();
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            out.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
        }
        return out.toString();
    }

    static String resetCode() {
        return String.format("%06d", (int) (Math.random() * 1_000_000));
    }

    static long csrfToken() {
        return ThreadLocalRandom.current().nextLong();
    }

    static String newSessionToken() {
        byte[] raw = new byte[24];
        SECURE.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    static long retryDelayMillis(int attempt) {
        return (1L << attempt) * 100 + ThreadLocalRandom.current().nextInt(250);
    }

    static <T> T pickAgent(List<T> agents) {
        return agents.get(new Random().nextInt(agents.size()));
    }
}

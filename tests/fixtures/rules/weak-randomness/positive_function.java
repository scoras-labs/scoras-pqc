package com.example;

import java.util.Random;

final class Codes {
    static String newResetCode() {
        Random random = new Random();
        return Long.toHexString(random.nextLong());
    }
}

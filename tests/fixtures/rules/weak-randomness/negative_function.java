package com.example;

import java.util.Random;

final class Delays {
    static int retryDelay() {
        return new Random().nextInt(500);
    }
}

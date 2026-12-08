package org.example.pages;

import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;

final class PageCache {
    private final Map<String, byte[]> pages;

    PageCache(Map<String, byte[]> pages) {
        this.pages = pages;
    }

    byte[] get(String url) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return pages.get(HexFormat.of().formatHex(digest.digest(url.getBytes())));
    }
}

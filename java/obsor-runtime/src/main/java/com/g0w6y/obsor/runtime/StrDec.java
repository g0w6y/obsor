package com.g0w6y.obsor.runtime;

import java.nio.charset.StandardCharsets;

public final class StrDec {
    private StrDec() {}

    public static String decrypt(String s, int key) {
        byte[] bytes = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) {
            bytes[i] = (byte) (s.charAt(i) ^ key);
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }
}

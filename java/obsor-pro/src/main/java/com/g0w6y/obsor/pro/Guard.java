package com.g0w6y.obsor.pro;

import java.lang.management.ManagementFactory;

public final class Guard {
    private Guard() {}

    public static void check(double timeBudgetSeconds) {
        String jvmArgs = String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments());
        if (jvmArgs.contains("jdwp") || jvmArgs.contains("agentlib")) {
            System.exit(1);
        }
        long start = System.nanoTime();
        long x = 0;
        for (int i = 0; i < 1_000_000; i++) x += i;
        double elapsed = (System.nanoTime() - start) / 1e9;
        if (elapsed > timeBudgetSeconds) System.exit(1);
    }
}

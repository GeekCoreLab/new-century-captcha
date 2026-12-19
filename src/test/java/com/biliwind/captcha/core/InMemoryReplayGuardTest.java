package com.biliwind.captcha.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class InMemoryReplayGuardTest {
    @Test
    void boundedStoreKeepsLiveEntriesAndReclaimsExpiredEntriesInExpiryOrder() {
        AtomicLong time = new AtomicLong(100);
        Clock clock = new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return Clock.fixed(instant(), zone); }
            @Override public Instant instant() { return Instant.ofEpochSecond(time.get()); }
        };
        InMemoryReplayGuard guard = new InMemoryReplayGuard(2, clock);
        assertFalse(guard.markOnce("invalid", 0));
        assertTrue(guard.markOnce("first", 10));
        assertTrue(guard.markOnce("second", 2));
        assertFalse(guard.markOnce("third", 5));
        time.addAndGet(2);
        assertTrue(guard.markOnce("third", 5));
        time.addAndGet(5);
        assertFalse(guard.markOnce("first", 5));
        assertTrue(guard.markOnce("second", 5));
        time.addAndGet(3);
        assertTrue(guard.markOnce("first", 1));
    }
}

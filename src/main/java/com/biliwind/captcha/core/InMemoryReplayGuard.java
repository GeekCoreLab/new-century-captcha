package com.biliwind.captcha.core;

import com.biliwind.captcha.spi.CaptchaReplayGuard;

import java.time.Clock;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Objects;
import java.util.PriorityQueue;
import java.util.Set;

/** 单进程原子防重放。容量耗尽时拒绝新请求，绝不提前淘汰有效记录。重启或多实例请用共享存储。 */
public final class InMemoryReplayGuard implements CaptchaReplayGuard {
    private record Entry(String id, long expiresAt) { }

    private final Set<String> used = new HashSet<>();
    private final PriorityQueue<Entry> expirations = new PriorityQueue<>(Comparator.comparingLong(Entry::expiresAt));
    private final int capacity;
    private final Clock clock;

    public InMemoryReplayGuard(int capacity) {
        this(capacity, Clock.systemUTC());
    }

    InMemoryReplayGuard(int capacity, Clock clock) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be positive");
        }
        this.capacity = capacity;
        this.clock = Objects.requireNonNull(clock);
    }

    @Override
    public synchronized boolean markOnce(String challengeId, long remainingSeconds) {
        if (challengeId == null || remainingSeconds <= 0) {
            return false;
        }
        long now = clock.instant().getEpochSecond();
        while (!expirations.isEmpty() && expirations.peek().expiresAt() <= now) {
            used.remove(expirations.remove().id());
        }
        long expiry = Math.addExact(now, remainingSeconds);
        if (used.size() >= capacity || !used.add(challengeId)) {
            return false;
        }
        expirations.add(new Entry(challengeId, expiry));
        return true;
    }
}

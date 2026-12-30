#!/usr/bin/env python3
"""蒙特卡洛检验：4096 次非零均匀取值出现 153 对碰撞是否属于正常波动。

固定随机种子，无第三方依赖；输出报告 5.2 节引用的期望、标准差与单侧概率。
"""
import collections
import random
import statistics

N, SPACE, SIMS, SEED = 4096, 65535, 1500, 7
OBSERVED_PAIRS, OBSERVED_DISTINCT = 153, 3949


def main():
    rng = random.Random(SEED)
    pairs, distinct = [], []
    for _ in range(SIMS):
        counts = collections.Counter(rng.randint(1, SPACE) for _ in range(N))
        pairs.append(sum(c * (c - 1) // 2 for c in counts.values()))
        distinct.append(len(counts))
    mean, sd = statistics.mean(pairs), statistics.stdev(pairs)
    print('模拟次数 %d，种子 %d，样本 %d，值域 1-%d' % (SIMS, SEED, N, SPACE))
    print('碰撞对数：期望 %.1f，标准差 %.1f，观测 %d，z=%+.2f' % (mean, sd, OBSERVED_PAIRS, (OBSERVED_PAIRS - mean) / sd))
    print('碰撞对数 95%% 区间：[%.0f, %.0f]' % (mean - 1.96 * sd, mean + 1.96 * sd))
    print('单侧 P(碰撞对数 >= %d) = %.3f' % (OBSERVED_PAIRS, sum(p >= OBSERVED_PAIRS for p in pairs) / SIMS))
    print('唯一值：期望 %.0f，标准差 %.1f，观测 %d' % (statistics.mean(distinct), statistics.stdev(distinct), OBSERVED_DISTINCT))
    print('唯一值理论期望 %.1f' % (SPACE * (1 - (1 - 1 / SPACE) ** N)))


if __name__ == '__main__':
    main()

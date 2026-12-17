"""Deterministic pure-Python Isolation Forest (Liu, Ting & Zhou, ICDM 2008).

Why not scikit-learn at serve time: the backend image installs only base dependencies,
and sklearn models persist via pickle, which executes code on load. This implementation
serialises to plain JSON (numbers and index arrays only), is validated structurally on
load, and scores in well under a millisecond per session at lab scale.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Any, Sequence

EULER_GAMMA = 0.5772156649015329
MAX_TRAVERSAL_DEPTH = 64


def average_path_length(n: int) -> float:
    """c(n): expected unsuccessful-search path length of a BST with n points."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + EULER_GAMMA) - 2.0 * (n - 1) / n


def _round_sig(x: float, digits: int = 7) -> float:
    return float(f"{x:.{digits}g}")


@dataclass
class Tree:
    """Flat pre-order tree; ``feature[i] == -1`` marks a leaf holding ``size[i]`` points."""

    feature: list[int]
    threshold: list[float]
    left: list[int]
    right: list[int]
    size: list[int]

    def path_length(self, x: Sequence[float]) -> float:
        node = 0
        depth = 0
        while self.feature[node] != -1 and depth < MAX_TRAVERSAL_DEPTH:
            node = self.left[node] if x[self.feature[node]] < self.threshold[node] else self.right[node]
            depth += 1
        return depth + average_path_length(self.size[node])

    def to_dict(self) -> dict[str, list[Any]]:
        return {"f": self.feature, "t": self.threshold, "l": self.left, "r": self.right, "n": self.size}


def _build_tree(
    data: list[list[float]], rng: random.Random, max_depth: int, n_features: int
) -> Tree:
    tree = Tree([], [], [], [], [])

    def new_node() -> int:
        tree.feature.append(-1)
        tree.threshold.append(0.0)
        tree.left.append(-1)
        tree.right.append(-1)
        tree.size.append(0)
        return len(tree.feature) - 1

    # Explicit stack (no recursion limits); children always get larger indices.
    root = new_node()
    stack: list[tuple[int, list[list[float]], int]] = [(root, data, 0)]
    while stack:
        node, rows, depth = stack.pop()
        tree.size[node] = len(rows)
        if depth >= max_depth or len(rows) <= 1:
            continue
        candidates = []
        for f in range(n_features):
            lo = min(r[f] for r in rows)
            hi = max(r[f] for r in rows)
            if hi > lo:
                candidates.append((f, lo, hi))
        if not candidates:
            continue
        f, lo, hi = candidates[rng.randrange(len(candidates))]
        thr = _round_sig(rng.uniform(lo, hi))
        if not (lo < thr <= hi):
            thr = hi
        left_rows = [r for r in rows if r[f] < thr]
        right_rows = [r for r in rows if r[f] >= thr]
        if not left_rows or not right_rows:
            continue
        tree.feature[node] = f
        tree.threshold[node] = thr
        left = new_node()
        right = new_node()
        tree.left[node] = left
        tree.right[node] = right
        stack.append((right, right_rows, depth + 1))
        stack.append((left, left_rows, depth + 1))
    return tree


class IsolationForest:
    def __init__(self, trees: list[Tree], sample_size: int, n_features: int) -> None:
        self.trees = trees
        self.sample_size = sample_size
        self.n_features = n_features
        self._c = average_path_length(sample_size)

    @classmethod
    def fit(
        cls,
        X: list[list[float]],
        *,
        n_trees: int = 100,
        sample_size: int = 256,
        seed: int = 0,
    ) -> "IsolationForest":
        if not X:
            raise ValueError("Isolation Forest needs at least one training row")
        n_features = len(X[0])
        psi = min(sample_size, len(X))
        max_depth = max(1, math.ceil(math.log2(max(psi, 2))))
        rng = random.Random(seed)
        trees = []
        for _ in range(n_trees):
            sample = rng.sample(X, psi)
            trees.append(_build_tree(sample, rng, max_depth, n_features))
        return cls(trees, psi, n_features)

    def mean_path_length(self, x: Sequence[float]) -> float:
        return sum(t.path_length(x) for t in self.trees) / len(self.trees)

    def score(self, x: Sequence[float]) -> float:
        """Anomaly score in (0, 1]; ~0.5 is ordinary, closer to 1 isolates quickly."""
        if len(x) != self.n_features:
            raise ValueError("feature vector length does not match the model")
        return 2.0 ** (-self.mean_path_length(x) / self._c) if self._c > 0 else 0.5

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_trees": len(self.trees),
            "sample_size": self.sample_size,
            "n_features": self.n_features,
            "trees": [t.to_dict() for t in self.trees],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IsolationForest":
        """Rebuild from JSON, rejecting anything that could loop, overflow or mis-index."""
        n_features = int(data["n_features"])
        sample_size = int(data["sample_size"])
        raw_trees = data["trees"]
        if not isinstance(raw_trees, list) or not raw_trees or len(raw_trees) > 2000:
            raise ValueError("invalid tree list")
        if not (1 <= n_features <= 512 and 2 <= sample_size <= 100_000):
            raise ValueError("invalid forest dimensions")
        trees: list[Tree] = []
        for raw in raw_trees:
            f, t, l, r, n = (list(raw[k]) for k in ("f", "t", "l", "r", "n"))
            size = len(f)
            if not size or any(len(a) != size for a in (t, l, r, n)):
                raise ValueError("ragged tree arrays")
            for i in range(size):
                fi = int(f[i])
                if fi == -1:
                    if int(n[i]) < 0:
                        raise ValueError("negative leaf size")
                    continue
                if not (0 <= fi < n_features):
                    raise ValueError("feature index out of range")
                if not (i < int(l[i]) < size and i < int(r[i]) < size):
                    raise ValueError("child index must point forward")
                if not math.isfinite(float(t[i])):
                    raise ValueError("non-finite threshold")
            trees.append(
                Tree(
                    [int(v) for v in f],
                    [float(v) for v in t],
                    [int(v) for v in l],
                    [int(v) for v in r],
                    [int(v) for v in n],
                )
            )
        return cls(trees, sample_size, n_features)

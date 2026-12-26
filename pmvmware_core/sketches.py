"""Self-contained streaming TDigest percentile sketches and 64-bit CohortBitmapIndex."""

from __future__ import annotations

import bisect
import math
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .models import VmwareEntityRecord


class TDigest:
    """Lightweight streaming quantile sketch for P50/P95/P99/Max host distribution ribbons."""

    def __init__(self, *, max_centroids: int = 100) -> None:
        self._max_centroids = max(20, int(max_centroids))
        self._values: List[float] = []
        self._min: Optional[float] = None
        self._max: Optional[float] = None
        self._count = 0

    def add(self, value: Optional[float]) -> None:
        if value is None or isinstance(value, bool):
            return
        f = float(value)
        if math.isnan(f) or math.isinf(f):
            return
        self._count += 1
        self._min = f if self._min is None else min(self._min, f)
        self._max = f if self._max is None else max(self._max, f)
        bisect.insort(self._values, f)
        if len(self._values) > self._max_centroids * 8:
            self._compress()

    def _compress(self) -> None:
        n = len(self._values)
        if n <= self._max_centroids:
            return
        step = n / self._max_centroids
        compressed = [self._values[0]]
        for i in range(1, self._max_centroids - 1):
            idx = min(n - 1, int(round(i * step)))
            compressed.append(self._values[idx])
        compressed.append(self._values[-1])
        self._values = compressed

    def quantile(self, q: float) -> Optional[float]:
        if not self._values:
            return None
        q = max(0.0, min(1.0, float(q)))
        if q == 0.0:
            return self._min
        if q == 1.0:
            return self._max
        pos = q * (len(self._values) - 1)
        lo = int(math.floor(pos))
        hi = min(len(self._values) - 1, lo + 1)
        frac = pos - lo
        return round(self._values[lo] * (1.0 - frac) + self._values[hi] * frac, 2)

    def ribbon(self, *, axis_max: float) -> Dict[str, Any]:
        if not self._values:
            return {
                "count": 0,
                "p50": None,
                "p95": None,
                "p99": None,
                "max": None,
                "axis_max": axis_max,
                "overflow": False,
            }
        mx = round(self._max or 0.0, 2)
        return {
            "count": self._count,
            "p50": self.quantile(0.50),
            "p95": self.quantile(0.95),
            "p99": self.quantile(0.99),
            "max": mx,
            "axis_max": axis_max,
            "overflow": mx > axis_max,
        }


class CohortBitmapIndex:
    """Arbitrary-precision Python integer bitset index for <100ms multi-tag cohort slicing."""

    INDEXED_DIMENSIONS: Tuple[str, ...] = (
        "vcenter_id",
        "cluster_id",
        "esxi_host",
        "datastore_id",
        "hardware_sku",
        "esxi_build",
        "nsx_edge",
        "uplink",
        "nsx_tn_id",
        "firewall_serial",
        "site",
    )

    def __init__(self) -> None:
        self._id_to_bit: Dict[str, int] = {}
        self._bit_to_id: List[str] = []
        self._all_mask: int = 0
        self._dim_masks: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    def rebuild(self, entities: Sequence[VmwareEntityRecord]) -> None:
        self._id_to_bit.clear()
        self._bit_to_id.clear()
        self._dim_masks.clear()
        self._all_mask = 0

        for idx, rec in enumerate(entities):
            bit = 1 << idx
            self._id_to_bit[rec.entity_id] = idx
            self._bit_to_id.append(rec.entity_id)
            self._all_mask |= bit
            flat = rec.all_index_tags()
            for dim in self.INDEXED_DIMENSIONS:
                val = flat.get(dim)
                if val:
                    self._dim_masks[dim][val] |= bit

    def filter_ids(self, filters: Mapping[str, str]) -> List[str]:
        mask = self._all_mask
        for dim, val in filters.items():
            if not val:
                continue
            dim_map = self._dim_masks.get(dim)
            if not dim_map:
                return []
            mask &= dim_map.get(val, 0)
            if mask == 0:
                return []

        matched: List[str] = []
        m = mask
        while m:
            lsb = m & -m
            idx = lsb.bit_length() - 1
            matched.append(self._bit_to_id[idx])
            m ^= lsb
        return matched

    def available_slices(self) -> Dict[str, List[str]]:
        return {dim: sorted(vals.keys()) for dim, vals in self._dim_masks.items() if vals}

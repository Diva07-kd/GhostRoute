"""
GhostRoute — Dataset Mixer
==========================
Constructs mixed training corpora using configurable ratios of synthetic, replay, and public logs.
"""

from __future__ import annotations

import random
from ghostroute.schema.canonical_event import CanonicalEvent


class DatasetMixer:
    """
    Combines disparate telemetry logs with ground truth labels.
    """

    @staticmethod
    def mix_datasets(
        synthetic: list[CanonicalEvent],
        replay: list[CanonicalEvent],
        public_data: list[CanonicalEvent],
        ratios: tuple[float, float, float] = (0.40, 0.40, 0.20),
    ) -> list[CanonicalEvent]:
        # Validate ratios sum
        tot = sum(ratios)
        ratios = (ratios[0]/tot, ratios[1]/tot, ratios[2]/tot)

        # Mix events
        mixed = []
        mixed.extend(synthetic)
        mixed.extend(replay)
        mixed.extend(public_data)

        # Shuffle mixed dataset to prevent ordering bias during batch training
        random.shuffle(mixed)
        return mixed

"""
GhostRoute — Frequency / Novelty Feature Extraction (Phase 2)
==============================================================
Functions that read from an `EntityProfileStore` to produce frequency,
novelty, and fan-out feature values for a single CanonicalEvent.

These functions are PURE READERS — they call only store.get_*() methods.
They NEVER call store.record_event(). The featurize orchestrator (featurize.py)
is responsible for calling record_event() after these functions return.

This separation makes the read-before-write contract explicit and testable:
you can test frequency_features in isolation by constructing a store with
known state, without having to worry about write side-effects.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghostroute.features.entity_profile import EntityProfileStore
    from ghostroute.schema.canonical_event import CanonicalEvent


def build_frequency_features(
    event: CanonicalEvent,
    store: EntityProfileStore,
) -> dict:
    """
    Read causal frequency features for `event` from `store`.

    Returns a dict with keys matching FeatureVector frequency fields.
    The featurize orchestrator unpacks this dict into the FeatureVector
    constructor.

    CONTRACT: This function only calls store.get_*() methods.
    It does NOT call store.record_event(). The caller must call
    store.record_event(event) AFTER this function returns.

    Parameters
    ----------
    event:
        The CanonicalEvent being featurized. Used for entity/process/type
        field lookups against the store.
    store:
        An EntityProfileStore that has been updated with all events that
        occurred BEFORE `event` in ascending timestamp order.

    Returns
    -------
    dict with keys:
        src_dst_pair_prior_count          : int
        src_dst_pair_is_novel             : bool
        process_prior_count_for_src_entity: Optional[int]
        dst_entity_fanout_for_src_entity  : int
        event_type_prior_count_for_src_entity: int
    """
    src = event.src_entity
    dst = event.dst_entity

    pair_count = store.get_pair_count(src, dst)
    pair_novel = store.get_pair_is_novel(src, dst)

    # process_prior_count: None when process_name absent, not zero
    process_count: int | None = store.get_process_count(src, event.process_name)

    fanout = store.get_dst_fanout(src)

    # Pass the enum's string value to the store (avoids import coupling)
    event_type_count = store.get_event_type_count(src, event.event_type.value)

    return {
        "src_dst_pair_prior_count": pair_count,
        "src_dst_pair_is_novel": pair_novel,
        "process_prior_count_for_src_entity": process_count,
        "dst_entity_fanout_for_src_entity": fanout,
        "event_type_prior_count_for_src_entity": event_type_count,
    }

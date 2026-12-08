"""Out-of-band interaction listening — confirm blind SSRF / XXE / RCE.

A local, dependency-free HTTP canary server that records the callbacks a
vulnerable target makes, keyed to a per-probe token, so blind classes that
leave no in-band signal can still be confirmed.
"""
from __future__ import annotations

from .listener import Interaction, OOBListener

__all__ = ["OOBListener", "Interaction"]

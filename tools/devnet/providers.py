"""Node-side extension point of the devnet: extra sections in a node's ``status``.

A plugin module registers ``name -> callable(node) -> JSON-able`` here, where ``node``
is the running :class:`tools.devnet.node.DevnetNode` (``node.p2p`` is the daemon,
``node.fabric`` its fabric). List the module under ``plugins`` in the devnet config;
every node process imports it before it starts, and ``status`` then carries the
section for the invariants to read. For example, a finality gadget::

    # mypkg/devnet_finality.py
    from tools.devnet.providers import STATUS_PROVIDERS

    STATUS_PROVIDERS["finality"] = lambda node: {...}  # e.g. finalized checkpoints
"""

STATUS_PROVIDERS: dict = {}

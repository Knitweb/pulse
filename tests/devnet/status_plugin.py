"""A devnet plugin used by the smoke test: one extra section in every node's status."""

from tools.devnet.providers import STATUS_PROVIDERS

STATUS_PROVIDERS["example"] = lambda node: {"name": node.spec["name"],
                                            "pending": len(node.p2p.account.pending)}

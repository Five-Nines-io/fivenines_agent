"""The Kubernetes agent: one small pod that reports a whole cluster.

docs/kubernetes-contract.md says what it sends. It has its own entry point
(__main__) and never goes through agent.py, which never imports this package.
"""

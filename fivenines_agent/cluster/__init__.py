"""The Kubernetes agent: one pod that reads its cluster and reports it.

docs/kubernetes-contract.md says what it sends. It has its own entry point
(__main__) and never goes through agent.py, which never imports this package.
"""

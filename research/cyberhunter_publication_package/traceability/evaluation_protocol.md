# Frozen Evaluation Protocol Template

1. Freeze code revision, container images, configuration, seeds, and dataset manifests.
2. Verify checksums and execute contract/adversarial tests.
3. Use scenario- or time-based train/validation/test splits.
4. Fit on training data, select on validation data, and freeze thresholds before holdout execution.
5. Run declared baselines and one-property-at-a-time ablations with identical candidate budgets.
6. Export immutable raw results and a failure log; do not transcribe tables manually.
7. Report effect sizes, intervals, null results, exclusions, and validity threats.
8. Conduct the counterbalanced analyst study only after technical stability and required ethics approval.

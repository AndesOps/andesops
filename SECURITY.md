# Security

This project is in private development. Report security concerns privately
to the repository owner; do not include credentials or raw infrastructure plans.

Treat Terraform plan input as sensitive. Use restricted temporary files and
avoid storing raw plans in pipeline logs, artifacts or version control.
Reports omit raw values and addresses by default, but operational metadata
may still be confidential. Do not run against employer systems without
authorization. The scanner does not execute Terraform or contact cloud APIs.

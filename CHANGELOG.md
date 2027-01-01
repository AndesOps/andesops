# Changelog

## 0.1.0a11 (alpha)
- Follow the dependencies that the JSON plan leaves out with `--graph`, which reads the output of
  `terraform graph`: locals, `dynamic` blocks and `replace_triggered_by`, also in new resources.
- Say which resources could also use what the plan deletes, because their identity has a role on its
  resource group or subscription. It is only information.

## 0.1.0a10 (alpha)
- Show who uses, in Azure, what the plan deletes or replaces, and what is inside it, with
  `andesops inventory --save` and `--inventory`. It works for every type of resource. New rules
  `AO-AZURE-123` and `AO-AZURE-124`. `andesops scan` still works offline.
- Say where each reason was seen, in the plan or in Azure, when an inventory is used.
- Fix the Markdown review on Windows, which stopped when its output was saved in a file.
- Read a policy that a Windows editor saved with a byte order mark.
- Say in the help and the guide that plans of Terraform before 1.8 need `--opentofu`.
- Test on Windows, and with Terraform 1.5 to 1.17.

## 0.1.0a9 (alpha)
- Publish to PyPI, so that `pip install andesops` works. Each version needs a manual approval, and
  no password is stored.
- Give each part of the code its own folder. Commands and reports are the same; the internal
  import paths are not, such as `andesops.output.markdown` instead of `andesops.markdown`.

## 0.1.0a8 (alpha)
- Write the first policy from three questions with `andesops init`.
- Publish AndesOps under the Apache License 2.0.

## 0.1.0a7 (alpha)
- Start a long review with the three main reasons, critical resources first.
- Explain a rule in the terminal with `andesops explain AO-AZURE-101`, or list them all.
- Treat an update of only `description` or `notes` in Azure like one of only tags: low.
- Report a subnet that gets default internet access and an API Management value that stops being
  secret (`AO-AZURE-117`).
- Add seven rules for Microsoft Entra ID (`azuread`), `AO-ENTRA-001` to `007`: administrator
  roles, permissions of applications, conditional access, identities and who has access.
- Read resources of `azapi` as their azurerm equivalent: 443 types of the Azure API and most of
  their settings. Add `AO-AZURE-122` for changes and actions on something that already exists.
- Raise or lower the attention of a rule with `[[adjust]]` in the policy. The review always says it.
- Match `types` of critical, deny and adjust rules also with the azapi equivalents.
- Check every type and attribute of the rules against the real schema of the providers in CI.
- Review real plans of azapi and azuread in CI, without an account.

## 0.1.0a6 (alpha)
- Read plans made by OpenTofu with `--opentofu`, because it does not record whether a plan is
  complete. Recognize its `forget, then create` operation. Reports say how the completeness is
  known (`plan_completeness`).
- Explain why each rule matters and what to do, and rewrite the README and contribution guide.
- Say when a network control acts on a critical resource, such as a security rule on the subnet
  that its group protects.
- Follow DNS, network peerings, load balancers and private endpoints to critical resources.
- Report databases, file services and other administration ports that open to the internet, not
  only SSH and RDP, also when Azure Firewall publishes them (`AO-AZURE-101`).
- Report Azure Firewall rules that allow everything (`AO-AZURE-121`).
- Report the loss of your own encryption key (`AO-AZURE-113`).
- Report less capacity (`AO-AZURE-119`): smaller sizes, fewer instances, less storage or lower
  scaling limits. Report the restart that a new size needs (`AO-AZURE-120`).

## 0.1.0a5 (alpha)
- Add a Markdown summary (`--format markdown`).
- Add twelve Azure rules that compare settings before and after, `AO-AZURE-101` to `112`:
  management ports, public and anonymous access, firewalls, keys, TLS, HTTPS, address ranges,
  broad roles, remote debugging and managed identities.
- Add five Azure rules, `AO-AZURE-113` to `117`: encryption, retention, redundancy, monitoring
  and protections.
- Mark critical resources in the policy with `[[critical]]` (`AO-RISK-009`). Deny rules also
  match the address before a move.
- Follow the dependents of moved resources, which were reported as undetermined.
- Review the 1115 types of azurerm 5.16.0 and recognize the role of 476, up from 105.
- Report deleted backups, replicas, protections and alerts (`AO-AZURE-118`), and deleted or
  replaced network services such as public addresses and DNS zones (`AO-AZURE-002`).

## 0.1.0a4 (alpha)
- Use the prior state in the plan to find what depended on removed resources and to cover
  references through `locals`. Deleting an unused resource no longer needs high attention.
- Add Azure rules for persistent data, network controls, access and management locks.
- Add a team policy file (`--policy`) with deny rules and exceptions that expire.
- Explain why Terraform replaces or deletes a resource, and recommend what to check.
- List every change by name in the text summary (risk contract 0.2).
- Follow data sources that Terraform already read (dependency contract 0.3).

## 0.1.0a3 (alpha)
- Rule-based review attention with reasons (`--risk`), a text summary (`--format text`)
  and an optional gate (`--fail-on`).

## 0.1.0a2 (alpha)
- Publish prereleases from the public repository.
- Resolve dependencies for `count`, `for_each`, nested modules, inputs and outputs.
- Verify the graph against a plan generated by Terraform 1.10.5.
- Report references through locals as an explicit blind spot.
- Dependency graph report contract 0.2: new `scope` value, `module_reference` evidence
  and `unresolved_local_references`.

## 0.1.0a1 (alpha)
- Add wheel/source archive validation and a tag-triggered prerelease workflow.
- Verify installation, CLI behavior, and checksums before publication.
- Initial offline plan parser and change classifier.
- JSON reporting and opt-in destructive change gate.
- Synthetic tests and proposed CI workflow.
- Opt-in root-module singleton dependency evidence, with deterministic graph output.
- Explicit coverage limits, redacted node IDs, ambiguity handling and graph budgets.
- Opt-in bounded potential-impact analysis with traceable shortest evidence paths.
- Cycle detection, deterministic reachability and coverage/budget diagnostics.

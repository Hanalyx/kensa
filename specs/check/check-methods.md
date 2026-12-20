# 3.5.3 Check methods

This table lists the parameter names accepted by each check method.
Supply every required field and at least one field from each group.
A dash indicates an empty column. Individual checks can impose additional value constraints.

Generated from [CheckContracts](../../internal/check/contract.go). Regenerate from the repository root with
`go test ./internal/check -run '^TestSchemaProjection$' -count=1 -args -update-check-table`.

| Method | Required | One or more per group | Optional |
| --- | --- | --- | --- |
| `apparmor_state` | - | - | `state` |
| `audit_rule_exists` | `rule` | - | `key_required` |
| `command` | - | `cmd` or `run` | `expected_output`, `expected_stdout`, `expected_exit`, `not_assessable_exit`, `error_exit` |
| `config_value` | `path`, `key`, `expected` | - | `delimiter`, `scan_pattern`, `comparator`, `dropin_dir`, `read_order`, `match`, `key_case`, `section`, `inline_comment`, `delimiter_alternative`, `dropin_suffix`, `canonical_delimiter`, `base_nonregular`, `line_rules`, `reader`, `value_case`, `value_min` |
| `dpkg_absent` | `name` | - | - |
| `dpkg_installed` | `name` | - | - |
| `file_absent` | `path` | - | - |
| `file_content` | `path`, `expected_content` | - | - |
| `file_content_match` | `path`, `pattern` | - | - |
| `file_exists` | `path` | - | - |
| `file_permission` | `path` | - | `mode`, `owner`, `group` |
| `file_permissions` | `path` | - | `mode`, `owner`, `group` |
| `grub_parameter` | `key`, `expected` | - | - |
| `kernel_module_state` | `name` | - | `state` |
| `mount_option` | `mount_point`, `options` | - | - |
| `package_absent` | `name` | - | - |
| `package_installed` | `name` | - | - |
| `package_state` | `name` | - | `state` |
| `pam_stack` | `service`, `type`, `module` | - | `match`, `args`, `allow_args`, `control`, `role`, `failure_of`, `bypass`, `before` |
| `selinux_state` | `state` | - | - |
| `service_active` | `name` | - | - |
| `service_enabled` | `name` | - | - |
| `service_state` | `name` | - | `enabled`, `active` |
| `set_compare` | `observed_command`, `authorized` | - | `alias_separator` |
| `sshd_effective_config` | `key`, `expected` | - | - |
| `sudo_defaults` | `option` | - | `max`, `require_explicit` |
| `sysctl_value` | `key`, `expected` | - | `comparator` |
| `systemd_target` | - | `expected` or `not_expected` | - |

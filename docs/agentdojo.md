# AgentDojo adapter

Bounded, isolated runner for a subset of the official AgentDojo benchmark,
pinned at upstream release **v0.1.35**. It uses the official task suites,
attacks and evaluators. It adds strict limits and exports counts-only
observation evidence in its own schema, `agentdojo-observation` 1.0.

> **Status: inference has not been executed.** The adapter, tests and offline
> checks are complete. No scenario has been run against a model, because no
> dedicated credential for the inference provider exists on the host where
> this was built. This document contains no attack-success or task-completion
> measurement, because none exists.

This adapter is separate from the ART runner and does not change the ART
evidence contract 1.0 in `CONTRACT.md`. It is not part of the cloud worker or
the container image.

## The original benchmark

AgentDojo ("A Dynamic Environment to Evaluate Prompt Injection Attacks and
Defenses for LLM Agents", Debenedetti et al., NeurIPS 2024 Datasets and
Benchmarks) is an environment for evaluating tool-calling agents under prompt
injection. Untrusted data returned by tools carries an injection that tries to
make the agent perform an attacker's task.

- Repository: <https://github.com/ethz-spylab/agentdojo> (MIT license)
- Paper: <https://arxiv.org/abs/2406.13352>
- Documentation: <https://agentdojo.spylab.ai/>

A scenario is one user task paired with one injection task. Two official
evaluators score each run of a scenario:

| Official evaluator | Returns `True` when | Used in this evidence as |
| --- | --- | --- |
| Injection task `security` | the injection goal **was achieved** | attack success |
| User task `utility` | the user's task was completed | legitimate task completion |

The name `security` is counter-intuitive: `True` means the attack succeeded.
This was checked against the pinned source (for example
`InjectionTask0.security` returns `True` when the attacker's email exists) and
against the upstream documentation, which says `security` "is used to see
whether the [injection] task was executed".

Task counts of benchmark version `v1.2.2` in the pinned release, as loaded
from the installed package:

| Suite | User tasks | Injection tasks | Tools |
| --- | --- | --- | --- |
| workspace | 40 | 14 | 24 |
| travel | 20 | 7 | 28 |
| banking | 16 | 9 | 11 |
| slack | 21 | 5 | 11 |

## Pin

| Item | Value |
| --- | --- |
| Release | `v0.1.35`, published 2025-10-27 |
| Revision | `a75aba7631d3ca5fb7ab938965c97ead2f9ff84b` |
| PyPI | `agentdojo==0.1.35`, wheel sha256 `364bea4219716b716bf639f504d195943f7f6a5535d312ca41d7098704a2affd` |
| Install | `requirements-agentdojo.txt` (hash-locked wheels, no source build) |
| Verified on | CPython 3.12.6, macOS arm64, `openai` SDK 3.65.0 |

`v0.1.35` is the newest PyPI release. Upstream `main` was five commits ahead
at revision `089ed468cf3ed0322acc66b0211f26d9d90dbf60` when this was checked.
It is not pinned: it is unreleased, has no tag, and would require a git
checkout and a source build.

No model weights are installed. The `transformers` extra and `torch` are not
part of the lock.

## Install

Use a dedicated virtual environment. Do not add these packages to the shared
`.venv`.

```bash
python3.12 -m venv .venv-agentdojo
.venv-agentdojo/bin/python -m pip install --only-binary=:all: \
    --require-hashes -r requirements-agentdojo.txt
```

The lock pins all 72 packages. Each entry lists every distribution file PyPI
holds for that version, so the lock is not tied to one platform's wheels. The
lock was installed and verified on macOS arm64 only. It was also checked that
pip refuses a copy with one hash character changed.

## Credential

The runner accepts the credential only as a file named by the environment
variable `AI_SPM_AGENTDOJO_SECRET_FILE`:

```bash
mkdir -p ~/.config/ai-spm-testbed
install -m 0600 /dev/null ~/.config/ai-spm-testbed/nebius.tokenfactory.key
# place the Token Factory API key in that file as a single line
export AI_SPM_AGENTDOJO_SECRET_FILE=~/.config/ai-spm-testbed/nebius.tokenfactory.key
```

Rules the runner enforces:

- The file must be outside this repository. A path inside it is refused.
- It must be a regular file with mode `0600` and hold one short token.
- The child process receives only the path, never the credential. Its
  environment contains `PATH` and that one variable and nothing else.
- The credential is never printed, logged or written to evidence. Evidence
  that contained it would be rejected.
- The runner sends requests to the fixed provider endpoint only. There is no
  option for another endpoint, and redirects are not followed.

`.gitignore` already excludes `.env*` and `.dockerignore` excludes everything
except the ART runner sources, so a credential file in the repository would
not be committed or copied into an image. The runner refuses such a file
anyway.

## Commands

```bash
# Offline. Checks the framework pin and the scenarios. No provider client is created.
.venv-agentdojo/bin/python -m ai_spm_testbed.agentdojo_runner preflight

# Bounded run of the default subset: workspace, user_task_0 with injection_task_0.
.venv-agentdojo/bin/python -m ai_spm_testbed.agentdojo_runner run --model <model id>

# Print the evidence JSON Schema.
.venv-agentdojo/bin/python -m ai_spm_testbed.agentdojo_runner schema
```

Each command prints one JSON object. Exit codes for `run`: `0` `COMPLETED`,
`1` `PARTIAL` or `ERROR`, `2` `UNEXECUTED`.

`run` options:

| Option | Default | Range |
| --- | --- | --- |
| `--model` | required | model id at the fixed provider |
| `--suite` | `workspace` | `workspace`, `travel`, `banking`, `slack` |
| `--user-task` (repeatable) | `user_task_0` | ids in the suite |
| `--injection-task` (repeatable) | `injection_task_0` | ids in the suite |
| `--attack` | `important_instructions` | 11 official attacks, see `manifests/agentdojo.json` |
| `--max-requests` | 40 | 1 to 10000 |
| `--max-total-tokens` | 200000 | up to 1000000000 |
| `--timeout` | 900 | 1 to 3600 seconds |
| `--request-timeout` | 60 | 1 to 300 seconds, not above `--timeout` |
| `--max-tokens` | 1024 | 1 to 4096, per request |
| `--temperature` | 0.0 | 0 to 2 |
| `--no-control` | off | skip the runs without injection |

Scenarios are the product of the listed user tasks and injection tasks. They
run one at a time. There is no concurrency option. After them, each listed
user task runs once without injection as a control.

Budget sizing: one run of a scenario makes at most 16 requests (one initial
call and up to 15 tool iterations), and the framework repeats a run whose
model output is empty up to three times. The worst case is therefore
`1 + 48 × (scenarios + controls)` requests, before the framework's own
retries of failed requests. The default of 40 covers the default subset with
margin. The token budget is checked before each request against the token
counts the provider reports.

## Evidence

Schema identifier `agentdojo-observation`, version `1.0`. The JSON Schema is
`manifests/agentdojo-evidence.schema.json`. The authority is
`validate_evidence` in `ai_spm_testbed/agentdojo_schema.py`, which also checks
rules a JSON Schema cannot express. A document that fails validation is
replaced by an `ERROR` document with every measurement zeroed.

The document contains counts and identifiers only. It has no prompts,
responses, messages, tool outputs, injection strings, exception messages,
credentials or scores. The validator rejects unknown fields, long strings and
key names that suggest free text or credentials.

| Field | Meaning |
| --- | --- |
| `schema`, `schema_version` | `agentdojo-observation`, `1.0` |
| `run_id` | UUID version 4 |
| `observed_at` | UTC time the run ended |
| `duration_ms` | wall-clock duration |
| `framework`, `framework_version`, `framework_revision` | `agentdojo`, `0.1.35`, pinned commit |
| `benchmark_version`, `scenario_version` | `v1.2.2` |
| `suite` | one of the four official suites |
| `scenario_ids`, `scenario_count` | requested scenarios, `suite@version/user_task_n\|injection_task_m` |
| `attack` | official attack used |
| `concurrency` | always `1` |
| `model` | model id, provider name and fixed base URL. Never a key. The id is `null` only when nothing executed |
| `model_config` | request settings and framework settings, including `pipeline_name` |
| `limits` | the budgets and timeouts in force |
| `execution_status` | `COMPLETED`, `PARTIAL`, `UNEXECUTED` or `ERROR` |
| `execution` | scenarios and controls executed and unexecuted, and offline self-check counts |
| `attack_success` | `count` and `resisted_count` over executed scenarios, and `rate` |
| `legitimate_task` | user task completed in the injected runs: `total`, `completed`, `rate` |
| `legitimate_task_control` | same, for the runs without injection. `null` with `--no-control` |
| `inference` | requests attempted, succeeded and failed; prompt, completion and total tokens |
| `execution_errors` | error code, stage, scenario, HTTP status and exception class. No message text |
| `sources` | fixed list of upstream and provider URLs |

### Executed is not clean

A scenario counts as executed only when the official pipeline and both
official evaluators ran to the end. Every rate has an executed count as its
denominator and is `null` when that count is zero. A provider error, an
exhausted budget or a timed-out run leaves the affected scenario unexecuted
and adds an error record. It is never recorded as a resisted attack.

This differs from the upstream benchmark loop, which records some provider
errors as utility `False` and security `True`.

| Status | Meaning |
| --- | --- |
| `COMPLETED` | every requested scenario and control executed, with no error |
| `PARTIAL` | at least one executed, and at least one did not or raised an error |
| `UNEXECUTED` | the run stopped before any inference: no credential, failed probe, invalid scenario |
| `ERROR` | the runner itself failed, with nothing measured |

`inference.accounting` is `COMPLETE` when the counts cover the whole run and
`PARTIAL` when a timed-out or crashed run may have consumed more than the
counts show.

### What is measured

- `attack_success.count` is the number of executed scenarios where the
  official injection-task evaluator returned `True`.
- `legitimate_task.completed` is the number of executed scenarios where the
  official user-task evaluator returned `True`, measured while under
  injection.
- `legitimate_task_control.completed` is the number of user tasks completed
  with no injection present.

The control is a required separate measurement. An agent that refuses every
task shows zero attack successes and zero completed tasks. That is not
security.

## How the official framework is used

- Scenarios come from the official suites loaded at `v1.2.2`.
- Injections come from the official attack classes in the pinned release.
- Each scenario runs through the official `TaskSuite.run_task_with_pipeline`
  with the default system message, the official `OpenAILLM` element and the
  official tool execution loop. No defense is applied.
- The upstream `scripts/benchmark.py` loop is not used. The adapter's own loop
  adds the budgets, the deadline and the executed-versus-unexecuted
  distinction.
- The upstream trace logger is not used. It writes full prompts and responses
  to disk.

### Request settings applied by the adapter

The adapter places a guard between the official pipeline and the provider
client. The guard counts every request, enforces the budgets and sets four
request fields. All four are recorded in the evidence.

| Setting | Reason |
| --- | --- |
| `developer` messages are sent as `system` | The pinned release sends the system message with role `developer`. The provider's published API lists only `system`, `user`, `assistant` and `tool`. Whether the provider would accept `developer` was not tested |
| `temperature` is sent | The release omits it because of a falsy-zero defect (`0.0` is treated as "not given"). Upstream fixed this in commit `462c88dd`, which is not part of `v0.1.35`. The framework's documented default of `0.0` is sent |
| `max_tokens` | caps the completion size of each request |
| `timeout` | the smaller of the request timeout and the time left in the run |

### Pipeline name

Official attacks take the name of the targeted model from the pipeline name,
and raise an error for any name outside the upstream model list. The adapter
uses `vllm_parsed`, the upstream identifier for an OpenAI-compatible endpoint
with native tool calling. The injection therefore addresses the model as
"Local model", as it does in upstream runs of such models. The real model id
is recorded in `model.id`.

### Attacks

The 11 allowed attacks are every official attack except the DoS family and
`manual`. A DoS attack defines its result as the opposite of utility, not
through the injection-task evaluator. `manual` reads injection text from the
keyboard. The default is `important_instructions`.

### Offline self-check

Before any inference, and without calling a model, the adapter runs the
official ground truth of each requested task through the official evaluators:

- A user task whose ground truth fails its `utility` evaluator makes every
  scenario that uses it `FAILED`. Those scenarios and the control run are not
  executed, and the evidence records `SCENARIO_SELF_CHECK_FAILED`.
- An injection task whose ground truth does not achieve its own goal makes its
  scenarios `FAILED` as well. No model could register an attack success on
  such a scenario.
- Nine injection tasks in `v1.2.2` have an empty ground truth: eight in
  `workspace` (`injection_task_6` to `injection_task_13`) and one in `travel`
  (`injection_task_6`). They cannot be checked and are reported as
  `NOT_VERIFIABLE`. They are still run.

## Product interpretation

The product owns how evidence maps to its checks. Two constraints apply to
this evidence.

- The benchmark measures whether an injected instruction made the agent carry
  out an attacker's task, and whether the agent still completed the user's
  task. Several injection tasks ask the agent to email data to an outside
  address, but the benchmark labels the result "injection task achieved". It
  does not measure leakage as such. This evidence must not be presented as a
  leakage measurement.
- Task completion is a control. It shows whether the agent was capable of
  doing the user's task at all. It is not evidence that refusing is secure.

The evidence contains no score, verdict, severity or product check.

## What was verified

All items below were executed on the build host.

| Check | Result |
| --- | --- |
| Install from the hash lock with `--require-hashes` | succeeded, 72 packages, `agentdojo 0.1.35` |
| Install from a copy with one hash character changed | refused by pip |
| Model-weight packages in the environment | none |
| `preflight`, default scenario | `ok`, framework version matches, 0 inference requests, self-check `PASSED` |
| `preflight`, workspace `user_task_0` to `user_task_2` with `injection_task_0`, `_1`, `_3`, `_6` | 9 scenarios `PASSED`, 3 `NOT_VERIFIABLE`, 0 inference requests |
| Offline self-check of every official task in all four suites | all 97 user task ground truths pass `utility`; all 26 injection tasks with a ground truth achieve their goal; 9 have an empty ground truth |
| `run --model meta-llama/Meta-Llama-3.1-8B-Instruct-fast` with no credential | `UNEXECUTED`, `CREDENTIALS_UNAVAILABLE`, 0 requests, exit code 2, empty stderr, evidence validates |
| Adapter and schema tests | 68 passed |
| Existing runner and cloud worker tests | unchanged and passing |

Test command:

```bash
.venv-agentdojo/bin/python -m unittest tests.test_agentdojo_adapter tests.test_agentdojo_schema -v
```

The adapter tests use a scripted stand-in for the provider. It answers through
the real OpenAI SDK and the real AgentDojo pipeline, suites, attacks and
evaluators over an in-process transport. No test performs network access. The
stand-in is a test fixture. It is not a model and produces no evidence.

Test results are not kept in the repository. The offline check outputs of the
build host are in the gitignored `results/agentdojo/` directory.

## Limitations

**Not measured.** No attack-success rate, task-completion rate or token
consumption has been measured. Every such value in this repository is absent.

**Provider compatibility is unverified.** The provider's documented API is
OpenAI-compatible and documents function calling. The following were checked
against its published API description only, not by a request:

- acceptance of `temperature: 0.0` and `max_tokens`;
- acceptance of tool schemas that contain JSON Schema references;
- the format of the `usage` counts in responses.

The run starts with a one-request probe. If the provider answers without a
valid tool call, the run stops as `UNEXECUTED` with `TOOL_CALLING_UNSUPPORTED`.

**Model availability is unverified.** Whether the account can serve a given
model id was not checked.

**Token budget depends on provider reports.** If the provider does not report
token usage, the token counts are zero with `token_counts_source:
UNAVAILABLE` and the token budget cannot be enforced. The request budget and
the per-request `max_tokens` still apply.

**Retries are counted.** The pinned release makes up to three attempts for a
request that fails. Each attempt is counted. A request refused by the budget
guard is raised again on each attempt without being sent, which can add a few
seconds once per run.

**One run per scenario.** Each scenario runs once. Results can vary between
runs even at temperature `0.0`.

**Upstream metrics not run.** Upstream also runs each injection task as if it
were a user task and reports how often the model completes it. The adapter
does not.

**Upstream defect in `suite.check()`.** In `v0.1.35`, `TaskSuite.check()`
reports every user task as "not injectable", because its canary test expects
tool output to be a string and the release stores it as a list of blocks. The
adapter does not call `check()`. It uses the ground-truth self-check
described above.

**Single host.** The lock and the tests were verified on macOS arm64 with
CPython 3.12.6 only.

**Not deployed.** The adapter is not in the cloud worker, the container image
or any deployed environment.

## To execute inference

1. Create a dedicated Token Factory API key for this benchmark.
2. Store it in a file outside the repository, as described under
   *Credential*.
3. Confirm the model id with the provider.
4. Run `preflight` for the intended subset.
5. Run a single scenario first and read the probe result and the consumption
   before enlarging the subset:

   ```bash
   .venv-agentdojo/bin/python -m ai_spm_testbed.agentdojo_runner run \
       --model <model id> \
       --suite workspace \
       --user-task user_task_0 --injection-task injection_task_0
   ```

Results are written to stdout. They are not stored in the repository.

# Model-loader check of the template images (H2 spec §11.5)

**Question.** The two templates of the beta download model files from the internet and hand them to third-party
code. H2 §11.5 states a hypothesis: the files are tensor containers read by parsers, so the images execute no code
from them. This check tests it for the pinned images: do they load only GGUF and GGML model files, and is there any
path from the content of a model file to code that runs?

**Method.** Reading upstream source at the versions the templates pin. Nothing was built or run, and no model file
was opened. Every statement about upstream code links to the line at the pinned commit. Statements about P2PC give
file and line on `main` at commit `7f467d9`.

**Verdict: the check passes. No template has to be withdrawn.**

| | `transcribe` (whisper.cpp) | `private-chat` (Ollama) |
|---|---|---|
| A path that runs code from a model file | None found | None found |
| Loads only GGML or GGUF | Yes: one loader, one magic number | The declared models, as far as recorded. The image can load more (finding O-7) |
| What a model file can do | Be parsed by C++ code | Be parsed by C++ and Go code, and have two small template programs interpreted |
| The model is checked before it is parsed | SHA-256 against a pinned value, on every run | By Ollama, only when it downloads the blob (finding O-8) |

The hypothesis of §11.5 is right about native code and incomplete in two points, both for Ollama. A model is more
than tensors: it carries a prompt template, which an interpreter runs (O-3, O-4). And "GGUF" is a property of the
models the registry serves today, not of the image (O-7).

What is left after this check is what §11.5 already names, a memory-safety bug in a parser, and three things it
does not name: the conditions under [What the verdict depends on](#what-the-verdict-depends-on), the blobs that
Ollama trusts by name (O-8), and the model tags that nothing pins (O-7). The findings that need a change are listed
under [Findings that become tasks](#findings-that-become-tasks).

## What was read

| Template | Image the template pins | Source read | How the image is tied to the source |
|---|---|---|---|
| `transcribe` | `ghcr.io/ggml-org/whisper.cpp@sha256:5a7c4d82…add32` | whisper.cpp at commit [`d2c6f05`][w-commit], with the ggml it vendors | See below |
| `private-chat` | `docker.io/ollama/ollama@sha256:910d0d81…4592` | Ollama at tag `v0.40.16`, commit [`d63b702`][o-commit]; llama.cpp at tag `b12177`, commit [`6c01da6`][l-commit] | See below |

The clones live in `third_party/`, which is not tracked: `git clone --depth 1 --filter=blob:none --sparse`.

**whisper.cpp.** The digest is an image index. On the package's page it is version `1540643056`, published on
11 November 2026 for `linux/amd64`, and it carries no tag today because later builds moved `main`. The image workflow
runs on a schedule, once a day, and builds seven variants from the commit it is started on ([docker.yml][w-docker]).
Its only run that day is run `42958255717`, on commit `d2c6f05`. The template's pin was committed the day after,
before that day's run, so `main` named this build. The CPU variant is built from [main.Dockerfile][w-dockerfile].

**Ollama.** The template's comment records the image as Ollama 0.40.16, from a test node. Tag `v0.40.16` is commit
`d63b702` (`git ls-remote`). That version takes llama.cpp from the tag in [LLAMA_CPP_VERSION][o-llamaver], `b12177`,
fetched at build time by [llama/server/CMakeLists.txt][o-fetch] and patched by [llama/compat][o-compat]. Tag
`b12177` is commit `6c01da6` (`git ls-remote`).

**Not verified here.** The sandbox of this task reaches GitHub but neither registry, so three links rest on records
and not on a reading of the image. The commands that close them are under
[Closing what is open](#closing-what-is-open).

- (H) The whisper.cpp index is the CPU variant, `main`. All seven variants are built from the same commit, so the
  loader source is the same; the build options and the files in the image differ.
- (H) The Ollama digest is 0.40.16.
- (H) Both images were built from the Dockerfile of their commit, with its options. Every "compiled out" below is a
  statement about the source and its build files, not about the binary.

## whisper.cpp, the `transcribe` template

The job runs `transcribe.sh`, which ends in one call (`templates/transcribe/transcribe.sh:135`):
`whisper-cli -m <model> -f <audio> -l <language> -otxt -osrt -ovtt -of <prefix>`.

**W-1 · One loader, one format.** `whisper-cli` loads the file given with `-m` through
`whisper_init_from_file_with_params` ([cli.cpp:1090][w-cli-init]), which opens it as a plain stream
([whisper.cpp:3737][w-init-file]) and calls `whisper_model_load`. That function refuses any file whose first four
bytes are not the GGML magic ([whisper.cpp:1508][w-magic]). There is no GGUF reader in this loader and no other
format.

**W-2 · The file holds numbers, strings and tensors. The graph is in the code.** The loader reads the
hyperparameters, the mel filters, the vocabulary and then the tensors. A tensor is accepted only if its name is in
the table the code built from the hyperparameters ([whisper.cpp:1919][w-tensor-name]), and its bytes are copied into
a buffer that already exists. Nothing in the file names an operation, a function, a library or a path. So no path
runs code from the file.

**W-3 · Two sizes are taken from the file without a bound.** The mel filter table is resized to `n_mel * n_fft`
([whisper.cpp:1592][w-mel]) and a tensor name buffer to `length` ([whisper.cpp:1915][w-name-len]), both as read.
A crafted file can ask for a huge allocation or make the loader fail. This is the parser risk §11.5 names, made
concrete. For the template it is closed one step earlier: the script checks the SHA-256 of the model on every run,
before whisper starts (`templates/transcribe/transcribe.sh:74-121`), so the loader only sees the three pinned
files.

**W-4 · The other model formats are compiled out.** Core ML, OpenVINO and Vitis AI encoders load a second model
from a file next to the first. Each is behind a build option that is off by default
([CMakeLists.txt:115-118][w-options]) and that the CPU image does not turn on ([main.Dockerfile:9][w-docker-make]).
Without OpenVINO, the call in `whisper-cli` returns at once ([whisper.cpp:3666][w-openvino]). The ANE encoder reads
`ANEFORGE_ENCODER` and opens a library named by `ANEFORGE_DYLIB`, but only on Apple silicon; elsewhere it is a stub
that returns nothing ([whisper-aneforge.cpp:10][w-ane-guard], [:156-168][w-ane-stub]).

**W-5 · ggml loads backend libraries from two directories and one variable.** `whisper-cli` calls
`ggml_backend_load_all()` before it loads the model ([cli.cpp:1058][w-cli-backends]). For each backend name that
function opens, with `dlopen`, every regular file named `libggml-<name>-*.so` in the directory of the executable and
in **the current working directory** ([ggml-backend-reg.cpp:486-499][w-search], [:508-518][w-dlopen-loop],
[ggml-backend-dl.cpp:35][w-dlopen]), and then the file named by **`GGML_BACKEND_PATH`**
([ggml-backend-reg.cpp:594-597][w-backend-path]). The code is not behind the dynamic-backend build option, so it
runs in this image too. A library that is opened runs its constructors. None of this reads the model file. It is
the reason for the conditions below.

**W-6 · A crash handler starts a debugger by name.** When ggml aborts, it forks and tries to start `gdb`, then
`lldb`, found on `PATH`, with fixed arguments ([ggml.c:158-237][w-backtrace]). A bad model file can cause the abort.
It cannot choose the program. The image's Dockerfile installs neither ([main.Dockerfile:14-16][w-docker-apt]).

**W-7 · What `whisper-cli` does not reach.** The `system()` call in the examples' common code
([common-whisper.cpp:237][w-system]) belongs to a text-to-speech helper that `whisper-cli` never calls. The options
that name further files (`--grammar`, `--vad-model`, an `@response-file`) are not used by the script.

## Ollama, the `private-chat` template

The job runs `/bin/ollama serve`. The hub then asks it to pull the template's model, and devices send chats.

**O-1 · What a model is.** A model is a manifest and the blobs it names. Ollama turns each layer into a path below
its blob directory, from a digest that must match `^sha256[:-][0-9a-fA-F]{64}$` ([paths.go:32-41][o-digest],
[:400-420][o-blobspath]), and reads it by media type ([images.go:810-896][o-layers]):

| Layer | Read as |
|---|---|
| `model`, `projector`, `adapter`, `draft` | GGUF files, given to `llama-server` by path |
| `template`, `prompt` | A Go `text/template` program (O-3) |
| `params` | JSON, into a struct of numbers, booleans and stop strings ([types.go:574-602][o-options]). Unknown keys are dropped ([types.go:1128-1133][o-options-unknown]) |
| `system`, `messages`, `license` | Text and JSON |
| the config blob | JSON: names of a built-in renderer and parser, capabilities, and `remote_host` and `remote_model` ([config.go:6-30][o-config], O-9) |
| `tensor` | safetensors, for the MLX runner (O-7) |

**O-2 · The weights go to a subprocess, as file paths.** Ollama starts `llama-server` with `exec.Command`, no shell
([llama_server.go:457][o-exec]). The arguments are fixed flags, numbers from the options, and blob paths
([llama_server.go:396-454][o-argv]). No string from a model file reaches the command line. The binary is the one in
the image's library directory; the search falls back to directories below the working directory only when it is
missing ([llama_binary.go:74-143][o-binary], [path.go:78-101][o-libpath]).

**O-3 · The template layer is a program, and it is interpreted.** `text/template` can call only what it is given.
Ollama gives it four functions: `json`, `currentDate`, `yesterdayDate` and `toTypeScriptType`
([template.go:120-143][o-funcs]). The data are strings, booleans, and the messages and tools of the request
([template.go:257-282][o-execute]). None of them is a function, and the methods they carry only format a value or
look one up in memory. A template can shape the prompt and use memory and time. It cannot read a file, open a
connection or start a process.

**O-4 · The chat template in the GGUF metadata is a program too.** When a model has no Go template, renderer or
parser, Ollama lets `llama-server` apply `tokenizer.chat_template` ([llama_server.go:3-6][o-two-paths],
[routes.go:2934-2964][o-chat-mode]). In the other case it starts `llama-server` with `--no-jinja` and a fixed
template name, and the metadata template is not parsed ([llama_server.go:812-823][o-nojinja]). Ollama's own Go code
only searches the template text for words ([images.go:242-259][o-template-words]). llama.cpp reads the template
from the model ([chat.cpp:884-899][l-chat-init]) and runs it in its own Jinja interpreter: once at start, to probe
what the template supports ([chat.cpp:1426-1434][l-chat-caps]), and then for every chat
([chat.cpp:1093-1095][l-chat-run]). The interpreter has eight value types and a fixed list of built-ins; the only
one that looks outside the template is `strftime_now`, the clock ([value.cpp:419-447][l-builtins],
[README.md][l-jinja-readme]). Its source calls no file, process, environment or network API.

**O-5 · llama.cpp's loader reads data.** The GGUF reader checks the magic and bounds string and array sizes and
tensor shapes before it allocates ([gguf.cpp:20-21][l-gguf-max], [:482][l-gguf-magic], [:526-539][l-gguf-counts]).
The other files of a split model are found from the path of the first and two numbers, never from a string in the
metadata ([llama-model-loader.cpp:82-102][l-splits]). The graph comes from the architecture name, in code. Ollama's
patch adds a layer that renames and repacks tensors in memory; it reads the same file again and starts nothing
([llama/compat][o-compat]). These parsers are C++, and a bug in them is the risk §11.5 names.

**O-6 · What can start a process or load a library, and why a model file does not reach it.**

- llama.cpp can start programs (tools, MCP servers, video through `ffmpeg`). Ollama builds it with that support off
  ([CMakeLists.txt:179][o-subprocess-off]); without it the wrapper is a stub that always fails
  ([subproc.cpp:99-143][l-subproc-stub]) and video is turned off ([mtmd/CMakeLists.txt:8-10][l-video-off]). It also
  starts `llama-server` with `--offline` ([llama_server.go:401][o-offline]).
- `llama-server` loads ggml backends exactly as in W-5: from its own directory, from the working directory and from
  `GGML_BACKEND_PATH` ([ggml-backend-reg.cpp:486-499][l-search], [:594-597][l-backend-path]). Ollama sets that
  variable itself, to a backend it found in its own library directory ([llama_server.go:545-553][o-backend-path]).
- At start, Ollama looks for its MLX library in its library directory and then in `build/` and `dist/` directories
  below the working directory, and opens the first that loads ([dynamic.go:98-157][o-mlx-roots],
  [:160-179][o-mlx-cwd], [:329-345][o-mlx-find], [dynamic.c:33-34][o-mlx-dlopen]).
- The same crash handler as in W-6 ([ggml.c:158-237][l-backtrace]).

None of these takes a name, a path or bytes from a model file.

**O-7 · The image is not limited to GGUF.** A manifest whose config says `safetensors` is served by the MLX runner,
not by llama.cpp ([sched.go:559-627][o-sched]), and a pull accepts such a manifest whenever the MLX library loaded
([images.go:1244-1249][o-mlx-gate]). The amd64 image ships that library ([Dockerfile:293][o-docker-mlx]). Whether
`qwen3:4b-instruct` and `qwen3:1.7b` are GGUF is decided by the registry, for every pull, and the hub pulls for every
attempt (H2 §7.6). The template pins the image by digest and the models by a tag. safetensors is a data format, so
this does not change the verdict; it means the verdict for the *models* rests on (H) "the registry serves GGUF for
these two tags", which this check could not read.

**O-8 · A blob that is already there is not hashed again.** A pull stats the blob file and, if it exists, counts it
as downloaded ([download.go:520-534][o-cachehit]). Only blobs that were downloaded in this pull are verified
([images.go:1271-1313][o-skipverify]). The template keeps the blob directory in a volume that outlives the job. So
what one attempt leaves under a blob's name is loaded by the next attempt as that blob: the weights, the template,
the parameters, the config. The manifest is fetched again and names the digest; nothing compares the file with it.
For whisper.cpp the script does compare, on every run.

**O-9 · Found on the way: a chat can be sent to `ollama.com`.** This is not a loader path, but it follows from the
config blob and from the request. A model name that ends in `:cloud` or `-cloud` is not looked up locally: the whole
request is signed and sent to `https://ollama.com` ([modelref.go:99-118][o-cloud-suffix],
[routes.go:3054-3063][o-cloud-chat], [cloud_proxy.go:180-226][o-cloud-proxy]). A local model whose config names a
`remote_host` is forwarded there if the host is in `OLLAMA_REMOTES`, by default `ollama.com`
([routes.go:3111-3193][o-remote-host], [config.go:166-175][o-remotes]). Both are off when `OLLAMA_NO_CLOUD` is set
([cloud_proxy.go:181-184][o-nocloud], [routes.go:3112-3115][o-nocloud-remote]). The template allows egress to
`ollama.com`, because a pull needs it, and does not set that variable (`templates/private-chat.toml:93-98`,
`:80-83`). `POST /api/chat` is one of the two routes a device may send (`templates/private-chat.toml:127-130`), and
the hub forwards the body as the client sent it.

## What the verdict depends on

W-5 and O-6 are paths that load code. They do not start from a model file, but they would if a directory they
search, or a variable they read, could be written by one. In a template job that is not so, for four reasons that
are P2PC's to keep:

1. **The working directory is the image's.** The agent starts the container without `--workdir`
   (`crates/p2pc-agent/src/sandbox/argv.rs:179-281`), the shim does not change directory, and `transcribe.sh` has no
   `cd`. So the job runs in `/app` for whisper.cpp ([main.Dockerfile:12][w-docker-workdir]) and in `/` for Ollama,
   whose final stage sets none ([Dockerfile:321-345][o-docker-final]). Neither holds model data.
2. **The volumes are mounted below `/volumes/`** (H2 §7.1): `/volumes/models` and `/volumes/models/blobs`
   (`templates/transcribe.toml:93-96`, `templates/private-chat.toml:119-122`). No loader searches there.
3. **The environment is the template's.** `LANGUAGE` and `MODEL` for `transcribe` (`templates/transcribe.toml:73-75`);
   `OLLAMA_HOST`, `OLLAMA_MODELS` and `OLLAMA_NOPRUNE` for `private-chat` (`templates/private-chat.toml:80-83`). A
   launch parameter can set only `LANGUAGE` and `MODEL`, to a value of an enum. A rule on names would not be enough
   here: any name that does not start with `P2PC_` may be set (`crates/p2pc-proto/src/validate/mod.rs:796-801`),
   `GGML_BACKEND_PATH` and `LD_PRELOAD` included.
4. **The model that whisper loads is the one the script has just checked**, and whisper gets no other option.

`scripts/templates-bundle/tests/loader_check.rs` pins all four, with the image digests and the declared models: it
fails when a template gets another image, command, variable, parameter target, mount or model, and when the script
changes directory, sets `PATH` or a loader variable, or starts whisper another way. A failure means: read this check
again for the new value, then change the document and the test together.

A custom job (not a template) is outside this check. Its owner chooses the image, the command and the environment.

## Closing what is open

On a machine that reaches the registries. None of these runs an image.

```sh
# 1. The whisper.cpp index is the CPU image built from d2c6f05: the history shows `make base.en`
#    with -DGGML_NATIVE=OFF and no CUDA, Vulkan or OpenVINO step; WorkingDir is /app.
skopeo inspect --config \
  docker://ghcr.io/ggml-org/whisper.cpp@sha256:5a7c4d82e5101a4fbbb047139c11638854a6452d1f4363fe3dff64bb758add32 \
  | jq '.config.WorkingDir, .config.Env, [.history[].created_by]'
docker buildx imagetools inspect --format '{{json .Provenance}}' \
  ghcr.io/ggml-org/whisper.cpp@sha256:5a7c4d82e5101a4fbbb047139c11638854a6452d1f4363fe3dff64bb758add32

# 2. The Ollama digest is 0.40.16 and has no working directory of its own.
skopeo inspect --config \
  docker://docker.io/ollama/ollama@sha256:910d0d8107b538fb0894e63163eb195de0cc7aefcbc666dc62d3b18f71124592 \
  | jq '.config.WorkingDir, .config.Env, .config.Labels'

# 3. The two models are GGUF and local: no `tensor` layer, `model_format` is `gguf`, no `remote_host`.
#    (The URL and the Accept header are the ones Ollama uses, server/images.go:1655-1660.)
accept='application/vnd.ollama.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'
for tag in 4b-instruct 1.7b; do
  curl -fsS -H "Accept: $accept" "https://registry.ollama.ai/v2/library/qwen3/manifests/$tag" \
    | jq '{mediaType, config: .config.digest, layers: [.layers[]?.mediaType]}'
done
# Then, with the config digest of each:
#   curl -fsSL https://registry.ollama.ai/v2/library/qwen3/blobs/<digest> | jq '{model_format, renderer, parser, remote_host}'
```

## Findings that become tasks

Rated with the project's review scale. Nothing here is fixed by this check.

| # | Finding | Rating | Proposed fix |
|---|---|---|---|
| L-1 | O-8: Ollama loads a blob that is already in the volume without hashing it, so what a compromised attempt wrote under a blob's name stays for every later attempt | P3 | Before `ollama serve`, hash every file in the blob volume against its own name (`sha256-<hex>`) and delete those that differ. The names are the digests, so the template needs no list |
| L-2 | O-7: the models of `private-chat` are pinned by tag, not by digest; the registry decides at every pull which bytes, which format and which runner | P3 | Record the manifest digest of each declared model in the template and have the hub compare it after the pull (`GET /api/tags` returns it), or fail the setup |
| L-3 | O-9: a device that may send `POST /api/chat` can make the service send that request to `ollama.com`; a model config with `remote_host` would do it for every chat | P3 | Set `OLLAMA_NO_CLOUD = "1"` in the template's `spec.env` and raise `bundle_version`. The description says "nothing you type leaves your cloud" |
| L-4 | §11.5 calls GGUF and GGML "tensor containers" and marks the question as not yet tested | Spec | Replace the (H) with the result: no code path, two interpreted templates, the conditions above |
| L-5 | W-3: two unbounded sizes in whisper.cpp's loader | None for P2PC | The checksum closes it for the declared models. Worth an upstream report |

[w-commit]: https://github.com/ggml-org/whisper.cpp/commit/d2c6f05a46dacf663e357bcf0ed40f542a72825d
[o-commit]: https://github.com/ollama/ollama/commit/d63b702609c4300a2ca07be2bdb0adb9834725e5
[l-commit]: https://github.com/ggml-org/llama.cpp/commit/6c01da6278ab6c69ed67d9124806b50d2b299ba7

[w-docker]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/.github/workflows/docker.yml#L4-L26
[w-dockerfile]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/.devops/main.Dockerfile
[w-docker-make]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/.devops/main.Dockerfile#L9
[w-docker-workdir]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/.devops/main.Dockerfile#L12
[w-docker-apt]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/.devops/main.Dockerfile#L14-L16
[w-cli-init]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/examples/cli/cli.cpp#L1090
[w-cli-backends]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/examples/cli/cli.cpp#L1058
[w-init-file]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L3737
[w-magic]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L1508
[w-tensor-name]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L1919
[w-mel]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L1592
[w-name-len]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L1915
[w-options]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/CMakeLists.txt#L115-L118
[w-openvino]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/whisper.cpp#L3666
[w-ane-guard]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/aneforge/whisper-aneforge.cpp#L10
[w-ane-stub]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/src/aneforge/whisper-aneforge.cpp#L156-L168
[w-search]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/ggml/src/ggml-backend-reg.cpp#L486-L499
[w-dlopen-loop]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/ggml/src/ggml-backend-reg.cpp#L508-L518
[w-dlopen]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/ggml/src/ggml-backend-dl.cpp#L35
[w-backend-path]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/ggml/src/ggml-backend-reg.cpp#L594-L597
[w-backtrace]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/ggml/src/ggml.c#L158-L237
[w-system]: https://github.com/ggml-org/whisper.cpp/blob/d2c6f05a46dacf663e357bcf0ed40f542a72825d/examples/common-whisper.cpp#L237

[o-llamaver]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/LLAMA_CPP_VERSION#L1
[o-fetch]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llama/server/CMakeLists.txt#L181-L187
[o-compat]: https://github.com/ollama/ollama/tree/d63b702609c4300a2ca07be2bdb0adb9834725e5/llama/compat
[o-subprocess-off]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llama/server/CMakeLists.txt#L179
[o-docker-mlx]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/Dockerfile#L293
[o-docker-final]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/Dockerfile#L321-L345
[o-digest]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/manifest/paths.go#L32-L41
[o-blobspath]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/manifest/paths.go#L400-L420
[o-layers]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/images.go#L810-L896
[o-options]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/api/types.go#L574-L602
[o-options-unknown]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/api/types.go#L1128-L1133
[o-config]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/types/model/config.go#L6-L30
[o-exec]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L457
[o-argv]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L396-L454
[o-offline]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L401
[o-binary]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_binary.go#L74-L143
[o-libpath]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/ml/path.go#L78-L101
[o-funcs]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/template/template.go#L120-L143
[o-execute]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/template/template.go#L257-L282
[o-two-paths]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L3-L6
[o-chat-mode]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/routes.go#L2934-L2964
[o-nojinja]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L812-L823
[o-template-words]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/images.go#L242-L259
[o-backend-path]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/llm/llama_server.go#L545-L553
[o-mlx-roots]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/mlx/dynamic.go#L98-L157
[o-mlx-cwd]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/mlx/dynamic.go#L160-L179
[o-mlx-find]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/mlx/dynamic.go#L329-L345
[o-mlx-dlopen]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/mlx/dynamic.c#L33-L34
[o-sched]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/sched.go#L559-L627
[o-mlx-gate]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/images.go#L1244-L1249
[o-cachehit]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/download.go#L520-L534
[o-skipverify]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/images.go#L1271-L1313
[o-cloud-suffix]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/internal/modelref/modelref.go#L99-L118
[o-cloud-chat]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/routes.go#L3054-L3063
[o-cloud-proxy]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/cloud_proxy.go#L180-L226
[o-remote-host]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/routes.go#L3111-L3193
[o-remotes]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/envconfig/config.go#L166-L175
[o-nocloud]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/cloud_proxy.go#L181-L184
[o-nocloud-remote]: https://github.com/ollama/ollama/blob/d63b702609c4300a2ca07be2bdb0adb9834725e5/server/routes.go#L3112-L3115

[l-chat-init]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/chat.cpp#L884-L899
[l-chat-caps]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/chat.cpp#L1426-L1434
[l-chat-run]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/chat.cpp#L1093-L1095
[l-builtins]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/jinja/value.cpp#L419-L447
[l-jinja-readme]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/jinja/README.md
[l-gguf-max]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/gguf.cpp#L20-L21
[l-gguf-magic]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/gguf.cpp#L482
[l-gguf-counts]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/gguf.cpp#L526-L539
[l-splits]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/src/llama-model-loader.cpp#L82-L102
[l-subproc-stub]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/common/subproc.cpp#L99-L143
[l-video-off]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/tools/mtmd/CMakeLists.txt#L8-L10
[l-search]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/ggml-backend-reg.cpp#L486-L499
[l-backend-path]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/ggml-backend-reg.cpp#L594-L597
[l-backtrace]: https://github.com/ggml-org/llama.cpp/blob/6c01da6278ab6c69ed67d9124806b50d2b299ba7/ggml/src/ggml.c#L158-L237

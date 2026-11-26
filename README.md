<!-- unleashedapi -->
<p align="center">
  <a href="https://unleashedapi.com/?utm_source=github&utm_medium=readme&utm_campaign=stonedmodder&utm_content=savemnt-offset-dumper">
    <img src="https://raw.githubusercontent.com/StonedModder/unleashedapi/main/assets/banner.png" alt="UnleashedAPI — uncensored OpenAI-compatible AI API. Free to start." width="100%">
  </a><br>
  <a href="https://unleashedapi.com/?utm_source=github&utm_medium=readme&utm_campaign=stonedmodder&utm_content=savemnt-offset-dumper"><strong>UnleashedAPI</strong></a> — uncensored OpenAI-compatible models. Free to start, no prompt logging.
</p>

# savemnt-offset-dumper

payload for the PlayStation 5 that resolves a set of firmware-specific offsets, scans process memory, dumps a process image, and
writes the results to disk. A toast notification reports success or failure. Written to `/data/savemntOffsets/`:

## What it does

On execution it:

1. **Reads the firmware version** via `kernel_get_fw_version()` and decodes it to
   a `MAJOR.MINOR` string.

2. **Finds the `SceShellCore` process** by walking the process list (`sysctl`
   `KERN_PROC`) and matching the command name.

3. **Resolves library exports to RVAs.** For each target module it looks up the
   module handle and map base in a process, then resolves each symbol and records
   its RVA (`addr - mapbase`). Modules and symbols:
   - `libSceSaveData.sprx` — `sceSaveDataMount`, `sceSaveDataUmount`,
     `sceSaveDataDirNameSearch`, `sceSaveDataTransferringMount`,
     `sceSaveDataInitialize3`
   - `libSceUserService.sprx` — `sceUserServiceGetInitialUser`,
     `sceUserServiceGetLoginUserIdList`, `sceUserServiceGetUserName`
   - `libSceLibcInternal.sprx` — `opendir`, `readdir`, `closedir`, `strcpy`,
     `fopen`, `fread`, `fclose`

   Export RVAs are process-independent, so if a module is not mapped into
   `SceShellCore` the payload loads it into its own process
   (`sceKernelLoadStartModule`) and resolves it there — the RVAs are identical.

4. **Scans `SceShellCore` memory for C-strings.** For each needle it reads the
   image in overlapping chunks (`mdbg_copyout`) and reports every NUL-terminated
   match as an RVA relative to the `SceShellCore` map base.

5. **Dumps the `SceShellCore` image.** Writes a flat 32 MiB blob starting at the
   map base, so that **file offset == RVA**. Unmapped pages are zero-filled to
   preserve alignment.

## Output

Written to `/data/savemntOffsets/`:

- `offset.txt` — firmware version, the resolved module bases and export RVAs, and
  the string-scan matches.
- `shellcore.bin` — the flat `SceShellCore` image dump (file offset == RVA).

## Building

Requires the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) and `make`.

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make
```

Produces `savemntdmp.elf`.

## Running

Send the built ELF to a console running a payload loader:

```sh
make PS5_HOST=<console-ip> PS5_PORT=9021 test
```

or load it manually with elfldr / ps5debug-NG. Results land in
`/data/savemntOffsets/`.

## License

GPL-3.0, matching the ps5-payload-sdk.

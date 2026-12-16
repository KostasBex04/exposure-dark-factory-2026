# Run Exposure Stage 2

From the repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-2 ./stage-2 && docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 -v exposure-stage-2-data:/data exposure-stage-2
```

`GET http://localhost:8080/health` returns HTTP 200 with `{"status":"ok"}` when startup and journal recovery are complete. Docker creates the named volume on first run. Restart with `docker restart exposure-stage-2`. Reuse the volume when replacing the container to retain its data, including completed idempotent responses.

The dashboard is at `http://localhost:8080/dashboard`. Enter the ops token and open the fleet. Changing ecosystems filters the exposure table. Refresh reuses the active token and filter.

## Transfer from Stage 1

The test endpoints transfer a journal, including caller tokens and saved responses. The Stage 2 Dockerfile repeats the accepted Stage 1 build steps and their pinned inputs through the key-generating layer. The top-level Python files in `stage-2/` are the frozen inputs from Stage 1 revision `9978fa229676d72fec387f26737941360f15d8c8`. The image installs the Stage 2 application from `service/` after that layer. Ordinary builds on the same Docker builder can reuse the key layer. For example, build Stage 2 with the launch instructions above, then build Stage 1 with `docker build -t exposure-stage-1 ./stage-1` on the same builder.

When builds do not share that layer, use the same 32-byte random key in the exporting Stage 1 container and the importing Stage 2 container. Mount the secret file read-only in each and set `EXPOSURE_SNAPSHOT_KEY_FILE` to its mounted path. It must be readable by UID `10001`. For example, include these arguments before the image name in both `docker run` commands, using an absolute path for `$snapshot_key_file`.

```sh
--mount "type=bind,source=$snapshot_key_file,target=/run/exposure/import.key,readonly" -e EXPOSURE_SNAPSHOT_KEY_FILE=/run/exposure/import.key
```

If Stage 1 is already running with its image key, restart it using the configured key and the same journal volume before exporting. GET `/_test/export` on Stage 1, then POST the returned JSON to `/_test/import` on Stage 2. Stage 2 loads historical packages into the `plain` ecosystem and preserves the exact saved status and JSON bytes for historical retries. New responses include ecosystems.

Separate builders, a bypassed or evicted build cache, and a different base image can produce different keys. Run an export/import check to confirm the build pair shares a key. An existing snapshot signed with a different key needs a fresh export from the previous service. Anyone with access to the shared key or the image containing its default key can authenticate snapshots for that trust configuration. Snapshots contain caller tokens.

## Planning and checks

The planner ranks slots by their projected risk reduction before the deployments’ next maintenance windows. Non-plain upgrades to the same target share a slot. Plans exclude freezes and yanked targets, and scans can still report yanked releases.

Run the synthetic checks from the repository root with Python 3.13.

```sh
python -B -m unittest discover -s stage-2 -v
```

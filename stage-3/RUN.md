# Run Exposure Stage 3

From the repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-3 ./stage-3 && docker run -d --name exposure-stage-3 -e PORT=8080 -p 8080:8080 -v exposure-stage-3-data:/data exposure-stage-3
```

`GET http://localhost:8080/health` returns HTTP 200 with `{"status":"ok"}` after startup and journal recovery. Docker creates the named volume on first run. Restart with `docker restart exposure-stage-3`. Reuse the volume when replacing the container to retain state and saved responses.

Open `http://localhost:8080/dashboard` and enter an ops token. The dashboard reads current fleet data and lets you filter the exposure table by ecosystem.

## Transfer from Stage 2

The Stage 3 Dockerfile retains the accepted Stage 2 key-generating layer. The top-level Python files are the frozen Stage 1 inputs originally pinned by Stage 2. Docker installs the Stage 3 application from `service/` after that layer. Ordinary builds on the same builder can share the layer. For example, build Stage 3 using the command above, then build Stage 2 with `docker build -t exposure-stage-2 ./stage-2` on that builder.

If the images use different default keys, configure the same 32-byte random key in both containers. Mount a secret file read-only and make it readable by UID `10001`. Include these arguments before the image name in both `docker run` commands, using an absolute path for `$snapshot_key_file`.

```sh
--mount "type=bind,source=$snapshot_key_file,target=/run/exposure/import.key,readonly" -e EXPOSURE_SNAPSHOT_KEY_FILE=/run/exposure/import.key
```

If the source is already running with its image key, restart it using the configured key and the same journal volume before exporting. GET `/_test/export` from Stage 2 and POST the returned JSON to `/_test/import` on Stage 3. Stage 3 preserves the source ecosystems and saved status and JSON bytes. Migrated releases have no dependency requirements. Historical reads after a Stage 2 import begin on the highest accepted day in that snapshot. Native Stage 3 snapshots retain the lower bound. Authenticated Stage 1 snapshots also remain supported.

Anyone with access to the shared key or the image containing its default key can authenticate snapshots for that trust configuration. Snapshots contain caller tokens.

## Planning and historical reads

The planner scores independent upgrades by projected risk reduction and searches for coordinated upgrades when releases have requirements. It checks dependencies and reverse requirements against the resulting inventory. Non-plain upgrades to the same target share a slot. Plans exclude frozen deployments and yanked targets. Scans can report yanked releases and unsatisfied requirements.

`GET /summary`, `GET /exposures`, and `GET /deployments/{deployment_id}` accept `as_of` to read the end of a day. Exposure records include `via`, computed from the requirements declared by the versions in that day's inventory.

Run the synthetic checks from the repository root with Python 3.13.

```sh
python -B -m unittest discover -s stage-3 -v
```

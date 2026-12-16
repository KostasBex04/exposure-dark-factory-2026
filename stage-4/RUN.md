# Run Exposure Stage 4

From the repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 ./stage-4 && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 -v exposure-stage-4-data:/data exposure-stage-4
```

`GET http://localhost:8080/health` returns HTTP 200 with `{"status":"ok"}` after startup and journal recovery. Docker creates the named volume on first run. Restart with `docker restart exposure-stage-4`. Reuse the volume when replacing the container to retain state and saved responses.

Open `http://localhost:8080/dashboard` and enter an ops token. The dashboard reads current fleet data and lets you filter the exposure table by ecosystem.

## Transfer from Stage 3

The Stage 4 Dockerfile retains the key-generating layer shared by the earlier stages. The top-level Python files are the inputs to that layer. Docker installs the Stage 4 application from `service/` afterward. Build Stage 4 using the command above, then build Stage 3 with `docker build -t exposure-stage-3 ./stage-3` on the same builder to share the default key.

If the images use different default keys, configure the same 32-byte random key in both containers. Mount a secret file read-only and make it readable by UID `10001`. Include these arguments before the image name in both `docker run` commands, using an absolute path for `$snapshot_key_file`.

```sh
--mount "type=bind,source=$snapshot_key_file,target=/run/exposure/import.key,readonly" -e EXPOSURE_SNAPSHOT_KEY_FILE=/run/exposure/import.key
```

If the source is already running with its image key, restart it using the configured key and the same journal volume before exporting. Send GET `/_test/export` to Stage 3 and POST the returned JSON to `/_test/import` on Stage 4. Stage 4 preserves the source history, dependencies, and saved HTTP status and JSON bytes. A scan's effective day and a `known` cutoff must each be at least the highest accepted day in the imported Stage 3 snapshot. Stage 4 exports retain those limits. Authenticated Stage 1 and Stage 2 snapshots also remain supported.

Anyone with access to the shared key or the image containing its default key can authenticate snapshots for that trust configuration. Snapshots contain caller tokens.

## Planning and historical reads

The planner scores independent upgrades by projected risk reduction and searches for coordinated upgrades when releases have requirements. It checks dependencies and reverse requirements against the resulting inventory. Non-plain upgrades to the same target share a slot. Plans exclude frozen deployments and yanked targets as well as accepted exposures when selecting exposures to close. Scans can report yanked releases and unsatisfied requirements. The latest effective scan records the deployment's inventory even when a team misses an upgrade.

`GET /summary`, `GET /exposures`, and `GET /deployments/{deployment_id}` accept `as_of` to read the end of a day, including accepted late scans. Add `known` to a summary or exposures read to see what the service knew then. Exposure records show the deadlines set by the advisory severity on the day read and any acceptance covering that day. Their `via` lists use the requirements of the versions in that day's inventory.

Run the synthetic checks from the repository root with Python 3.13.

```sh
python -B -m unittest discover -s stage-4 -v
```

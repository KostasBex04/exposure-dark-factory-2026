# Run Exposure Stage 1

From the repository root, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 ./stage-1 && docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 -v exposure-stage-1-data:/data exposure-stage-1
```

`GET http://localhost:8080/health` returns HTTP 200 with `{"status":"ok"}` when startup and journal recovery are complete. Docker creates the named volume on first run. Restart with `docker restart exposure-stage-1`. Reuse the volume when replacing the container to retain its data, including completed idempotent responses.

The service uses Python 3.13 and its standard library. The test reset endpoint seeds a fixture's callers and deployments. The export and import endpoints transfer a versioned journal between instances, including the reset, each accepted mutation, and the saved responses for valid keyed requests. Treat snapshots as sensitive because the test fixtures' tokens are part of the state.

Snapshots carry an HMAC-SHA-256 tag. The Docker build generates a key so containers from the same image can exchange snapshots by default. To exchange snapshots across images built with different keys, mount the same secret file read-only into each container and set `EXPOSURE_SNAPSHOT_KEY_FILE` to its in-container path. The file must contain 32 random bytes and be readable by the service UID `10001`. Anyone who can access that secret or the image containing its default key can authenticate snapshots for that trust configuration. Imports require the authenticated format. An existing journal can be exported again after upgrading.

The planner scores each upgrade by the net exposure risk it removes through the day before the deployment's next maintenance window. It considers newly opened exposures in that score, prefers the oldest equally scored qualifying target, and uses deployment and package IDs to break fleet-wide ties. Whenever slots are available, it includes an eligible upgrade that closes an exposure even if its score is zero or negative.

Run the synthetic checks from the repository root with Python 3.13.

```sh
python -B -m unittest discover -s stage-1 -v
```

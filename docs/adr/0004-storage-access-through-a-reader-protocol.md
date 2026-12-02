# Storage access goes through a reader protocol, with obstore as the default

deepfetch's core reads storage only through a public async `ObjectReader` protocol with two methods: `read_range(obj, start, end)` and `head(obj)`. The manifest writer's uploads use a separate `ObjectWriter` protocol whose `open_upload(obj)` returns a sink with `write`, `close` and `abort`. The first release ships two adapters that implement both protocols. `ObstoreReader` is the default and obstore is a required dependency. `Boto3Reader` wraps a caller's sync boto3 client and runs its calls in a thread pool sized from the client's `max_pool_connections`, with a `max_workers` override. deepfetch never imports boto3, so it never constrains the caller's boto3 version. A caller passes `reader=` with any `ObjectReader`. With no reader, deepfetch builds an `S3Store` from the standard AWS environment variables and passes keyword arguments through to it.

obstore is the default because the use case is one fetch per **Member** at the highest request rate possible, and obstore did 14,063 requests per second against 4,896 for aioboto3 on 16 KB reads (research for issue #3). It is 0.x and SigV4 only. The protocol limits that risk: replacing the default touches one adapter. `Boto3Reader` covers Dell ECS deployments that need SigV2 and callers that already configure a boto3 client, as the first consumer does.

## Considered options

- **aiobotocore as the default.** It keeps SigV2, but it pins botocore to a narrow window behind current boto3 and carries botocore's per-request CPU cost. Rejected.
- **boto3 in a thread pool as the default.** It is the most mature client, but threads cap the request rate under an async core. Kept as the caller-supplied adapter, not the default.
- **`client=` with type detection.** It is shorter to call, but it guesses at types and hides what was passed from the type checker. Rejected for an explicit `reader=`.

## Consequences

- Every read sends `If-Match`, plus `versionId` when the source object has one, and the core also compares the response ETag. Both checks raise the same error, so a server that ignores `If-Match` is still covered.
- An aiobotocore adapter waits until an async caller needs SigV2.
- Tests can run the core against a local-file `ObjectReader` with no object storage.
- Later research ("Check Dell ECS S3 compatibility from its documentation", #19) found that ECS has supported SigV4 since 3.0, and no Dell source says any version needs SigV2. The SigV2 reason for `Boto3Reader` is therefore weak. The adapter stays for callers who already configure a boto3 client.

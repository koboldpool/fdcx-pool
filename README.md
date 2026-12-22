# fdcx-pool

The FDCX mining pool server and payout script that Kobold Pool runs (https://koboldpool.com).

## Build

Put the fdcx-hash source (commit ab0d3b0) as `quarantine/fdcx-hash-ab0d3b0.tar.gz`, then:

```
mkdir -p out
docker run --rm -i -v "$PWD/quarantine:/q:ro" -v "$PWD:/work:ro" -v "$PWD/out:/out" rust:1.96-bookworm bash -c "cp -r /work/fdcx-pool /tmp/p && cd /tmp/p && cargo fetch && bash /work/scripts/build-pool.sh"
```

## Licence

Apache-2.0. The FDCX hash it links is MPL-2.0.

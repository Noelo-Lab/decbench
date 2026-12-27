# rev.ng decompiler image for decbench.
#
# Build:
#   decbench decompiler-build revng
#
# rev.ng publishes only a rolling `revng/revng:latest` nightly, so the base is
# pinned by digest: revision 79e6304, built 2026-12-10. To move to a newer one,
# update the digest here and the image tag in decbench/decompilers/revng.py.
#
# Run (RevngDecompiler does this):
#   docker run --rm -v /path/to/bin:/in/bin:ro -v /tmp/out:/work \
#     decbench/revng:20261210-79e6304 /in/bin /work 3300

FROM revng/revng@sha256:2540fe699f4c395e9f2b2b3cb5fc28d121edde6e5b18fdf2c3a1c32575d9bbf7

COPY revng-decompile.py /opt/revng-decompile.py

WORKDIR /work

ENTRYPOINT ["/revng/root/bin/python3.14", "/opt/revng-decompile.py"]

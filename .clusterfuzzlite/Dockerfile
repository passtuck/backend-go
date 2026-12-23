FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:d3ae8375123de20f0aaf25f3799029f51d929ecc1c7eeb4f95f896985f9b0198
ENV GOTOOLCHAIN=auto
COPY . $SRC/backend-go
WORKDIR $SRC/backend-go
COPY .clusterfuzzlite/build.sh $SRC/

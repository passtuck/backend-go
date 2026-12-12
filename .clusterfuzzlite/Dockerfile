FROM gcr.io/oss-fuzz-base/base-builder-go
ENV GOTOOLCHAIN=auto
COPY . $SRC/backend-go
WORKDIR $SRC/backend-go
COPY .clusterfuzzlite/build.sh $SRC/

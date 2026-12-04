FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=1.0.0
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/passtuck ./cmd/passtuck

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/passtuck /usr/local/bin/passtuck
ENV PORT=8080 \
    WEB_DIST=/srv/web
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/passtuck"]

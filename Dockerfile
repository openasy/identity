# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied.
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
ENV IDENTITY_DB=/data/identity.db
VOLUME /data
EXPOSE 8080

package dev.kxwie.studios.kiwinative.loader;

final class BitTreeDecoder extends LiteralModel {
    final DistanceDecoder parent;

    BitTreeDecoder(DistanceDecoder parent) {
        this.parent = parent;
    }
}

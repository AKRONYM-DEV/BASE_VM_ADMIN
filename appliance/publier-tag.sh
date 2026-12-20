#!/usr/bin/env bash
# Outil poste de publication seulement. La clé privée ne quitte jamais ce poste.
set -euo pipefail
umask 077
if (( $# < 4 || $# > 5 )); then
    echo 'Usage : publier-tag.sh DEPOT vVERSION COMMIT CLE_PRIVEE [--replace-lightweight]' >&2; exit 2
fi
repo=$1 tag=$2 target=$3 key=$(realpath -e -- "$4")
replace=${5:-}
[[ -z $replace || $replace == --replace-lightweight ]] || exit 2
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.(0|[1-9][0-9]*))?$ ]] || { echo 'Tag invalide.' >&2; exit 2; }
[[ -f $key && -f $key.pub ]] || { echo 'Clé de signature AKRONYM existante requise.' >&2; exit 2; }
git -C "$repo" fetch --no-tags origin main
commit=$(git -C "$repo" rev-parse --verify --end-of-options "$target^{commit}")
[[ $(git -C "$repo" show "$commit:VERSION") == "${tag#v}" ]] || { echo 'VERSION ne correspond pas au tag.' >&2; exit 1; }
ref="refs/tags/$tag"
remote=$(git -C "$repo" ls-remote --tags --refs origin "$ref")
remote_sha=${remote%%$'\t'*}
# Do not replace an annotated or different tag. A pre-existing lightweight tag pointing at
# exactly the intended commit can be converted only on explicit request, under a lease.
if [[ -n $remote_sha && ( $remote_sha != "$commit" || $replace != --replace-lightweight ) ]]; then
    echo "Tag distant déjà présent ($remote_sha). Aucun remplacement. Pour un tag léger sur ce même commit seulement : --replace-lightweight." >&2
    exit 1
fi
signers=$(mktemp)
trap 'rm -f -- "$signers"' EXIT
awk 'NF>=2 {print "akronym namespaces=\"git\" "$1" "$2; exit}' "$key.pub" > "$signers"
verify=(git -C "$repo" -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$signers" verify-tag)
if git -C "$repo" show-ref --verify --quiet "$ref"; then
    [[ $(git -C "$repo" rev-parse "$ref^{commit}") == "$commit" ]] || { echo 'Tag local sur un autre commit : aucune modification.' >&2; exit 1; }
    if [[ $(git -C "$repo" cat-file -t "$ref") == tag ]]; then
        "${verify[@]}" "$ref"
    else
        git -C "$repo" -c gpg.format=ssh -c "user.signingkey=$key" tag -s -f "$tag" "$commit" -m "$tag"
    fi
else
    git -C "$repo" -c gpg.format=ssh -c "user.signingkey=$key" tag -s "$tag" "$commit" -m "$tag"
fi
"${verify[@]}" "$ref"
git -C "$repo" cat-file tag "$ref" | grep -Fxq "tag $tag"
# An unsigned lightweight ref can only be replaced if it has not changed since the lookup.
if [[ -n $remote_sha ]]; then
    git -C "$repo" push --force-with-lease="$ref:$remote_sha" origin "$ref:$ref"
else
    git -C "$repo" push origin "$ref:$ref"
fi
echo "Tag $tag publié et signé ($commit). Choisir ce tag existant dans GitHub Releases."

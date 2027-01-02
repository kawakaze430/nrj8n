{{- define "nrj8n.sovereignImage" -}}
{{- $registry := required "A trusted local registry is required" .registry -}}
{{- $repo := required "A fixed image repository is required" .image.repository -}}
{{- $digest := required "An immutable sha256 image digest is required" .image.digest -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?$" $registry) -}}{{ fail "Invalid local registry" }}{{- end -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9._/-]*$" $repo)) (contains ".." $repo) -}}{{ fail "Invalid repository" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $digest) -}}{{ fail "Unpinned image" }}{{- end -}}
{{- printf "%s/%s@%s" $registry $repo $digest -}}
{{- end -}}

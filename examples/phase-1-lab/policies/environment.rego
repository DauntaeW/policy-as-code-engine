package main

deny contains msg if {
    some resource in input.resource_changes

    resource.type == "terraform_data"

    resource.change.actions[_] in {"create", "update"}

    resource_input := object.get(resource.change.after, "input", {})
    environment := object.get(resource_input, "environment", "")

    not environment in {"dev", "staging", "prod"}

    msg := sprintf(
        "Resource %s has an invalid environment value: %v",
        [resource.address, environment]
    )
}


import os
import replicate


def transform_image(reference_image, prompt):
    """
    Submit an image transformation request to Replicate.
    """

    api_token = os.getenv("REPLICATE_API_TOKEN")

    if not api_token:
        raise RuntimeError("Replicate API token is missing.")

    model = os.getenv("REPLICATE_MODEL")

    if not model:
        raise RuntimeError("Replicate model is not configured.")

    with open(reference_image, "rb") as image_file:
        output = replicate.run(
            model,
            input={
                "image": image_file,
                "prompt": prompt
            }
        )

    return output


def get_provider_status():
    return {
        "provider": "Replicate",
        "configured": bool(
            os.getenv("REPLICATE_API_TOKEN")
            and os.getenv("REPLICATE_MODEL")
        )
    }

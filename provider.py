
import os
import replicate


MODEL = "bytedance/dreamactor-m2.0"


def transform_video(reference_image, driving_video):
    if not os.getenv("REPLICATE_API_TOKEN"):
        raise RuntimeError("Replicate API token missing")

    with open(reference_image, "rb") as image:
        with open(driving_video, "rb") as video:
            output = replicate.run(
                MODEL,
                input={
                    "image": image,
                    "video": video
                }
            )

    return output


def get_provider_status():
    return {
        "provider": "Replicate",
        "model": MODEL,
        "configured": bool(
            os.getenv("REPLICATE_API_TOKEN")
        )
    }

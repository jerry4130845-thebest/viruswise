"""Small transparent PNG assets embedded for source and frozen desktop builds."""
from base64 import b64decode
from io import BytesIO

import customtkinter as ctk
from PIL import Image

_PNG = {
    "cleanup": (
        "iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAABqUlEQVR4nO2Y/Y3DIAzFM0JG6QgZ"
        "oSN0lG6QURiBETJCR+F00kWyLPP4sImpLkj806DyfvbDRiwppeWbp7uAG8BbwA3gLWAmgEdKKaSU"
        "YmGGv7XTAfwKqx1hNoC1Qfw51pkAXkzcIVjnYGteMwFw+0jR5VkysdEI+yBhNaDmAKXqwq3xAWs/"
        "FVZrqlY99rhyFG32LwBqG5T1NLPQ1NNdgAfAaSmrO43q/3o2DC2HbPT/9WwYyYZHZTRRlGkfiVdn"
        "IFVGE0W5qWxaALwBQC47KMp0vD0AqCUi+yaJpAAPD4An23Qj3/YKgJ38vrFvzysA0KY8O6twW6VR"
        "RsEYBoDSzgE2ARitv6QPcEuUItqSsWYtFgC09ElikU1QSR4KkCuLkl0kW53rUVMcCpDbWDqw0sEu"
        "BWI4AEo9HTsorciKwwHQ4aMjgubG1zY3MUsAWv64LXJ2U3dhDUBtZQngIqfuwhoAtDm/Oueu0uou"
        "rAGwSL+6C2sAlgEAXTqsANBrXO0r3eUA/ElRM7q6sBbA8sWu+3FAA2D1Yqd6ntEATDHdBdwA3gJu"
        "AG8B2vkDmVfJLdQ7o14AAAAASUVORK5CYII="
    ),
    "disk": (
        "iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAABJklEQVR4nO2Y4Q2EIAyFHcURbhRH"
        "cRNHcQRHcARGcIReLjkTUwGLxb7j0ibvJ+V9WJpiR0Rdy4IbcAC0AQdAG3AAtAELgBcRzUS0GGv+"
        "7q0G+CRCxVwDAB0qgIElWw1KZ2V7DhqAiSXrDS5mz/acNADhkCgYmC/et9pJVJb4y+eSjCW1WFn8"
        "7o13AHj7tDK/6xjJdqpO8KBEB6j+hA9KVMKpxYj2ySVqIqnFqPZZ7OM2uZEuK0FSewEwie4KzMvp"
        "LsYAkNPnVZy6YQxgQbvMxFIKsAHLZ9emATgtACjrxwFaAog97mMP79RPANEj/UmAVHvlrS3Xhu8M"
        "hQ7wNyWEkgM0DdD8KPFrIQJofpxG/U6/UrQNoy+oWnADDoA24ABoAw6ANqDVG2LpKioy+S8CAAAA"
        "AElFTkSuQmCC"
    ),
}


def tool_icon(name):
    try:
        with Image.open(BytesIO(b64decode(_PNG[name])), formats=["PNG"]) as image:
            return ctk.CTkImage(image.convert("RGBA"), size=(18, 18))
    except (KeyError, OSError, ValueError):
        return None

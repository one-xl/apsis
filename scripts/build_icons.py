"""将生成的 Apsis 图标主图裁剪为圆角 RGBA PNG 与标准多层 Windows .ico 文件。"""

import math
import sys
from pathlib import Path
from PIL import Image, ImageDraw


def make_squircle_mask(size: int, radius: int) -> Image.Image:
    """生成超采样抗锯齿圆角遮罩。"""
    scale = 4
    big = size * scale
    mask = Image.new("L", (big, big), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((0, 0, big - 1, big - 1), radius=radius * scale, fill=255)
    return mask.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets = root / "assets"
    master_path = assets / "apsis-icon-master.png"
    if not master_path.is_file():
        print(f"找不到原图: {master_path}", file=sys.stderr)
        sys.exit(1)

    src = Image.open(master_path).convert("RGBA")
    side = min(src.size)
    left = (src.width - side) // 2
    top = (src.height - side) // 2
    square = src.crop((left, top, left + side, top + side))

    base_256 = square.resize((256, 256), Image.Resampling.LANCZOS)
    mask_256 = make_squircle_mask(256, radius=54)
    icon_256 = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    icon_256.paste(base_256, (0, 0), mask_256)
    icon_256.save(assets / "apsis-icon-256.png", format="PNG")

    icon_64 = icon_256.resize((64, 64), Image.Resampling.LANCZOS)
    icon_64.save(assets / "apsis-icon-64.png", format="PNG")

    # 生成标准 Windows 多尺寸 ICO（256/128/64/48/32/16）
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)]
    icon_256.save(assets / "apsis.ico", format="ICO", sizes=sizes)
    print("已生成 assets/apsis-icon-256.png, assets/apsis-icon-64.png, assets/apsis.ico")


if __name__ == "__main__":
    main()

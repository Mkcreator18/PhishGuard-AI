import os
from PIL import Image, ImageDraw

# Configuration
ICON_SIZES = [16, 48, 128]
ICON_DIR = "extension/icons"
COLOR_BG = "#1e293b"  # Enterprise Dark
COLOR_FG = "#10b981"  # Security Green

def create_icon(size):
    img = Image.new('RGBA', (size, size), color=(0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Draw Shield Circle
    margin = size * 0.05
    draw.ellipse(
        [margin, margin, size - margin, size - margin], 
        fill=COLOR_BG, 
        outline=COLOR_FG, 
        width=int(max(1, size * 0.05))
    )
    
    # Draw Center Indicator
    center = size / 2
    r_center = size * 0.2
    draw.rectangle(
        [center - r_center, center - r_center, center + r_center, center + r_center],
        fill=COLOR_FG
    )

    path = os.path.join(ICON_DIR, f"icon{size}.png")
    img.save(path)
    print(f"[+] Created {path}")

def main():
    if not os.path.exists(ICON_DIR):
        os.makedirs(ICON_DIR)
    
    try:
        for size in ICON_SIZES:
            create_icon(size)
        print("✅ Icons generated successfully.")
    except ImportError:
        print("❌ Error: Pillow missing. Run 'pip install pillow'")

if __name__ == "__main__":
    main()
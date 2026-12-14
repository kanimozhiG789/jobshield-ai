from io import BytesIO

import pymupdf
import pytesseract
from PIL import Image


# Tesseract Windows installation path
pytesseract.pytesseract.tesseract_cmd = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe"
)


def extract_text_from_upload(file):
    """
    Extract text from an uploaded image or PDF.
    Supports PNG, JPG, JPEG and PDF.
    """

    filename = file.filename.lower()
    file_bytes = file.read()

    if filename.endswith((".png", ".jpg", ".jpeg")):

        image = Image.open(BytesIO(file_bytes))
        extracted_text = pytesseract.image_to_string(
            image,
            lang="eng"
        )

    elif filename.endswith(".pdf"):

        pdf = pymupdf.open(
            stream=file_bytes,
            filetype="pdf"
        )

        if len(pdf) > 5:
            pdf.close()
            raise ValueError("PDF must contain no more than 5 pages.")

        extracted_pages = []

        for page in pdf:

            page_text = page.get_text().strip()

            if not page_text:
                pix = page.get_pixmap(
                    matrix=pymupdf.Matrix(2, 2)
                )

                image = Image.open(
                    BytesIO(pix.tobytes("png"))
                )

                page_text = pytesseract.image_to_string(
                    image,
                    lang="eng"
                )

            extracted_pages.append(page_text)

        pdf.close()

        extracted_text = "\n".join(extracted_pages)

    else:
        raise ValueError(
            "Only PNG, JPG, JPEG and PDF files are supported."
        )

    extracted_text = extracted_text.strip()

    if not extracted_text:
        raise ValueError(
            "No readable text found. Please upload a clearer job poster."
        )

    return extracted_text[:15000]
import os

import requests


class GoogleLoginFlowService:
    GOOGLE_ACCESS_TOKEN_OBTAIN_URL = os.environ["TOKEN_URL"]
    GOOGLE_USER_INFO_URL = os.environ["USERINFO_URL"]

    def get_tokens(self, code):
        response = requests.post(self.GOOGLE_ACCESS_TOKEN_OBTAIN_URL, data={"code": code})
        return response.json()

    def get_user_info(self, access_token):
        response = requests.get(self.GOOGLE_USER_INFO_URL, params={"access_token": access_token})
        return response.json()

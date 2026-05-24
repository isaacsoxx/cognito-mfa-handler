import {
  AdminListDevicesCommand,
  CognitoIdentityProviderClient,
} from '@aws-sdk/client-cognito-identity-provider';
import { VerifyAuthChallengeResponseTriggerHandler } from 'aws-lambda';

const logInfo = (message: string) => {
  console.log(
    JSON.stringify({
      level: 'INFO',
      message: message,
    }),
  );
};

const cognitoClient = new CognitoIdentityProviderClient({
  region: 'us-east-2',
});

const verifyTrustedDevice = async (
  deviceKey: string,
  username: string,
): Promise<boolean> => {
  const adminListDevicesCommand = new AdminListDevicesCommand({
    UserPoolId: 'us-east-2_7gntZkynp',
    Username: username,
    Limit: 60,
  });
  const userDevices = await cognitoClient.send(adminListDevicesCommand);

  const isDeviceMatched = userDevices.Devices?.find(
    (d) => d.DeviceKey === deviceKey,
  );

  logInfo(
    `Trust devices for user ${username}: ${JSON.stringify(
      userDevices,
    )}. Matched device ${JSON.stringify(isDeviceMatched)}`,
  );

  return !!isDeviceMatched;
};

export const handler: VerifyAuthChallengeResponseTriggerHandler = async (
  event: any,
) => {
  logInfo(
    `VerifyAuthChallenge event triggered by user = ${
      event.userName
    } with event data = ${JSON.stringify(event)}.`,
  );

  const deviceKey = event.request.clientMetadata?.deviceId;

  if (deviceKey) {
    const username = event.userName;
    const trustedStatus = await verifyTrustedDevice(deviceKey, username);
    logInfo(
      `Device key ${deviceKey} for username ${username} resulted in trust status ${trustedStatus}.`,
    );
  }

  const expectedAnswer =
    event.request.privateChallengeParameters?.expectedAnswer;
  const userAnswer = event.request.challengeAnswer;
  const isValidAnswer =
    typeof expectedAnswer === 'string' &&
    typeof userAnswer === 'string' &&
    userAnswer === expectedAnswer;

  event.response = {
    answerCorrect: isValidAnswer,
  };
  return event;
};
